from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any, Iterable

from core.graph_schema import Capability
from core.inventory import InventorySnapshot
from core.schemas import Confidence, Finding, Resource


PRINCIPAL_TYPES = {"IAMUser", "IAMGroup", "IAMRole"}
POLICY_TYPES = {"IAMPolicy", "IAMInlinePolicy"}
POLICY_RELATIONSHIPS = {"ATTACHED_POLICY", "INLINE_POLICY"}
EFFECTIVE_PERMISSION_ASSUMPTION = (
    "Effective permission is derived from collected identity policies; SCP, RCP, "
    "session policies, resource policies and complete deny precedence are not fully resolved."
)
TRUST_ASSUMPTION = (
    "sts:AssumeRole is a candidate capability until the target role trust policy is matched."
)


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _statements(document: Any) -> list[dict[str, Any]]:
    if not isinstance(document, dict):
        return []
    return [item for item in _as_list(document.get("Statement")) if isinstance(item, dict)]


def _finding_dict(value: Finding | dict[str, Any]) -> dict[str, Any]:
    return value.to_dict() if isinstance(value, Finding) else value


def _lower_confidence(left: Confidence, right: Confidence) -> Confidence:
    order = {
        Confidence.UNKNOWN: 0,
        Confidence.LOW: 1,
        Confidence.MEDIUM: 2,
        Confidence.HIGH: 3,
    }
    return left if order[left] <= order[right] else right


def _iam_pattern_matches(pattern: str, value: str) -> bool:
    # IAM Resource wildcards use '*' and '?'. Other characters, including
    # brackets in an S3 object key, remain literal.
    expression = re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".")
    return re.fullmatch(expression, value) is not None


def capability_matches_resource(
    capability: Capability,
    resource_arn: str,
    *,
    resource_type: str | None = None,
) -> bool:
    """Return whether a normalized capability can target an ARN.

    S3 object patterns are considered applicable to their owning bucket node so
    GraphBuilder can create a permission edge to that bucket. Matching remains
    case-sensitive because S3 keys and IAM Resource values can be case-sensitive.
    """
    if not isinstance(resource_arn, str) or not resource_arn:
        return False
    s3_suffix = resource_arn.split(":s3:::", 1)[1] if ":s3:::" in resource_arn else None
    is_s3_bucket = resource_type == "S3Bucket" or (
        resource_type is None and s3_suffix is not None and "/" not in s3_suffix
    )
    for pattern in capability.resource_patterns:
        if pattern == "*" or _iam_pattern_matches(pattern, resource_arn):
            return True
        if capability.service == "s3" and is_s3_bucket and ":s3:::" in pattern:
            bucket_pattern = pattern.split("/", 1)[0]
            if _iam_pattern_matches(bucket_pattern, resource_arn.rstrip("/")):
                return True
    return False


@dataclass
class CapabilityResolution:
    capabilities: list[Capability] = field(default_factory=list)
    status: str = "COMPLETE"
    coverage_complete: bool = True
    unresolved_policy_ids: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "status": self.status,
            "coverage_complete": self.coverage_complete,
            "capability_count": len(self.capabilities),
            "unresolved_policy_ids": sorted(set(self.unresolved_policy_ids)),
            "limitations": sorted(set(self.limitations)),
            "capabilities": [item.to_dict() for item in sorted(self.capabilities, key=lambda item: item.id)],
        }


class CapabilityResolver:
    """Resolve collected IAM identity policies without making AWS API calls."""

    def resolve(
        self,
        snapshot: InventorySnapshot,
        findings: Iterable[Finding | dict[str, Any]] = (),
    ) -> CapabilityResolution:
        snapshot.validate_references()
        by_id = {item.id: item for item in snapshot.resources}
        finding_values = [
            payload for payload in (_finding_dict(item) for item in findings) if isinstance(payload, dict)
        ]
        iam_results = [item for item in snapshot.collector_results if item.collector == "iam"]
        iam_issues = [issue for item in iam_results for issue in item.issues]
        coverage_complete = bool(iam_results) and all(
            item.successful_operations > 0 and not item.issues for item in iam_results
        )
        limitations = [EFFECTIVE_PERMISSION_ASSUMPTION]
        if not coverage_complete:
            limitations.append(
                "IAM collection coverage is incomplete; missing policy data is unknown, not evidence that permission is absent."
            )

        bindings: list[tuple[Resource, Resource]] = []
        boundary_principals: set[str] = set()
        for relationship in snapshot.relationships:
            relation = relationship.relationship_type.value
            if relation not in POLICY_RELATIONSHIPS:
                continue
            principal = by_id.get(relationship.source_id)
            policy = by_id.get(relationship.target_id)
            if not principal or principal.resource_type not in PRINCIPAL_TYPES:
                continue
            if relationship.evidence.get("permission_boundary"):
                boundary_principals.add(principal.id)
                continue
            if policy and policy.resource_type in POLICY_TYPES:
                bindings.append((principal, policy))

        has_deny_by_principal: dict[str, bool] = {}
        for principal, policy in bindings:
            has_deny_by_principal[principal.id] = has_deny_by_principal.get(principal.id, False) or any(
                str(statement.get("Effect", "")).lower() == "deny"
                for statement in _statements(policy.properties.get("document"))
            )

        resolved: dict[str, Capability] = {}
        unresolved_policy_ids: set[str] = set()
        for principal, policy in sorted(bindings, key=lambda item: (item[0].id, item[1].id)):
            document = policy.properties.get("document")
            if not isinstance(document, dict):
                unresolved_policy_ids.add(policy.id)
                continue
            for statement in _statements(document):
                if str(statement.get("Effect", "")).lower() != "allow":
                    continue
                if "NotAction" in statement or "NotResource" in statement:
                    unresolved_policy_ids.add(policy.id)
                    limitations.append(
                        "NotAction and NotResource statements are preserved as unresolved instead of being treated as grants."
                    )
                    continue
                actions = [str(item).lower() for item in _as_list(statement.get("Action")) if isinstance(item, str)]
                resources = [item for item in _as_list(statement.get("Resource")) if isinstance(item, str) and item]
                if not actions or not resources:
                    unresolved_policy_ids.add(policy.id)
                    continue
                conditions = statement.get("Condition") or {}
                if not isinstance(conditions, dict):
                    unresolved_policy_ids.add(policy.id)
                    limitations.append("A policy statement with a non-object Condition was not resolved.")
                    continue

                base_assumptions = [EFFECTIVE_PERMISSION_ASSUMPTION]
                confidence = Confidence.MEDIUM
                if principal.id in boundary_principals:
                    confidence = Confidence.LOW
                    base_assumptions.append("A permission boundary exists and may further restrict this capability.")
                if has_deny_by_principal.get(principal.id):
                    confidence = Confidence.LOW
                    base_assumptions.append("One or more collected Deny statements may override this Allow capability.")
                if iam_issues:
                    confidence = Confidence.LOW
                    base_assumptions.append(
                        "IAM collection contains errors; uncollected policies or controls may change effective permission."
                    )
                if conditions:
                    base_assumptions.append("The policy condition must be satisfied at request time.")

                s3_actions = [item for item in actions if item in {"*", "s3:*", "s3:getobject", "s3:putobject"}]
                s3_access = []
                if any(item in {"*", "s3:*", "s3:getobject"} for item in s3_actions):
                    s3_access.append("READ")
                if any(item in {"*", "s3:*", "s3:putobject"} for item in s3_actions):
                    s3_access.append("WRITE")
                if s3_access:
                    self._merge(
                        resolved,
                        Capability(
                            principal_id=principal.id,
                            service="s3",
                            actions=s3_actions,
                            access=s3_access,
                            resource_patterns=resources,
                            source_policy_ids=[policy.id],
                            source_finding_ids=self._finding_ids(finding_values, principal, policy, "s3"),
                            confidence=confidence,
                            assumptions=base_assumptions,
                            conditions=conditions,
                            source_snapshot_ids=[snapshot.context.session_id],
                            observed_at=snapshot.observed_at,
                        ),
                    )

                assume_actions = [item for item in actions if item in {"*", "sts:*", "sts:assumerole"}]
                if assume_actions:
                    self._merge(
                        resolved,
                        Capability(
                            principal_id=principal.id,
                            service="sts",
                            actions=assume_actions,
                            access=["ASSUME"],
                            resource_patterns=resources,
                            source_policy_ids=[policy.id],
                            source_finding_ids=self._finding_ids(finding_values, principal, policy, "sts"),
                            confidence=confidence,
                            assumptions=[*base_assumptions, TRUST_ASSUMPTION],
                            conditions=conditions,
                            source_snapshot_ids=[snapshot.context.session_id],
                            observed_at=snapshot.observed_at,
                        ),
                    )

                relevant_but_unsupported = any(
                    item.startswith("s3:") or item.startswith("sts:") for item in actions
                ) and not (s3_actions or assume_actions)
                if relevant_but_unsupported:
                    unresolved_policy_ids.add(policy.id)
                    limitations.append(
                        "Some S3 or STS action patterns are outside the M05.2 resolver allow-list."
                    )

        status = "PARTIAL" if unresolved_policy_ids or not coverage_complete else "COMPLETE"
        return CapabilityResolution(
            capabilities=sorted(resolved.values(), key=lambda item: item.id),
            status=status,
            coverage_complete=coverage_complete,
            unresolved_policy_ids=sorted(unresolved_policy_ids),
            limitations=limitations,
        )

    @staticmethod
    def _finding_ids(
        findings: list[dict[str, Any]],
        principal: Resource,
        policy: Resource,
        service: str,
    ) -> list[str]:
        accepted_effects = {
            "s3": {"iam_to_s3", "broad_iam_privilege", "service_wide_privilege"},
            "sts": {"broad_iam_privilege", "service_wide_privilege"},
        }[service]
        result = []
        for finding in findings:
            same_principal = (
                finding.get("resource_id") == principal.resource_id
                or principal.resource_arn and finding.get("resource_arn") == principal.resource_arn
            )
            related_policy = policy.id in _as_list(finding.get("related_resources"))
            if (same_principal or related_policy) and finding.get("attack_effect") in accepted_effects:
                finding_id = finding.get("id")
                if isinstance(finding_id, str) and finding_id:
                    result.append(finding_id)
        return sorted(set(result))

    @staticmethod
    def _merge(target: dict[str, Capability], candidate: Capability) -> None:
        existing = target.get(candidate.id)
        if existing is None:
            target[candidate.id] = candidate
            return
        existing.source_policy_ids = sorted(set(existing.source_policy_ids + candidate.source_policy_ids))
        existing.source_finding_ids = sorted(set(existing.source_finding_ids + candidate.source_finding_ids))
        existing.source_snapshot_ids = sorted(set(existing.source_snapshot_ids + candidate.source_snapshot_ids))
        existing.assumptions = sorted(set(existing.assumptions + candidate.assumptions))
        existing.confidence = _lower_confidence(existing.confidence, candidate.confidence)


__all__ = [
    "CapabilityResolution",
    "CapabilityResolver",
    "capability_matches_resource",
]
