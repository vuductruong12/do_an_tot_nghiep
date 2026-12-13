from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from core.graph_schema import GraphNode
from core.schemas import Finding, Relationship, Resource


DETECTION_EFFECTS = {
    "reduced_audit_visibility",
    "incomplete_audit_coverage",
    "incomplete_management_event_visibility",
    "reduced_threat_detection",
}


@dataclass
class EdgeProposal:
    source_id: str
    target_id: str
    edge_type: str
    edge_class: str
    traversal_allowed: bool
    source_account_id: str | None
    target_account_id: str | None
    evidence: dict[str, Any] = field(default_factory=dict)
    assumptions: list[str] = field(default_factory=list)


@dataclass
class AdapterContext:
    finding: Finding
    resource: Resource
    resource_node: GraphNode
    finding_node: GraphNode
    internet_node: GraphNode
    relationships: list[Relationship]
    resource_by_id: dict[str, Resource]
    node_by_resource_id: dict[str, GraphNode]

    def outgoing(self, source_id: str, relation: str) -> list[Relationship]:
        return [
            item
            for item in self.relationships
            if item.source_id == source_id and item.relationship_type.value == relation
        ]


Adapter = Callable[[AdapterContext], list[EdgeProposal]]


def _finding_evidence(context: AdapterContext) -> dict[str, Any]:
    return {"findings": {context.finding.id: dict(context.finding.evidence)}}


def _internet_to_resource(
    context: AdapterContext,
    *,
    edge_type: str,
    edge_class: str,
) -> list[EdgeProposal]:
    return [EdgeProposal(
        source_id=context.internet_node.id,
        target_id=context.resource_node.id,
        edge_type=edge_type,
        edge_class=edge_class,
        traversal_allowed=True,
        source_account_id=None,
        target_account_id=context.resource_node.account_id,
        evidence=_finding_evidence(context),
        assumptions=list(context.finding.assumptions),
    )]


def internet_to_ec2(context: AdapterContext) -> list[EdgeProposal]:
    return _internet_to_resource(
        context,
        edge_type="REACHABLE_FROM_INTERNET",
        edge_class="NETWORK",
    )


def public_s3_read(context: AdapterContext) -> list[EdgeProposal]:
    return _internet_to_resource(
        context,
        edge_type="CAN_READ",
        edge_class="PERMISSION",
    )


def public_s3_write(context: AdapterContext) -> list[EdgeProposal]:
    return _internet_to_resource(
        context,
        edge_type="CAN_WRITE",
        edge_class="PERMISSION",
    )


def potential_metadata_credential_access(context: AdapterContext) -> list[EdgeProposal]:
    proposals = []
    profile_ids = [
        item.target_id for item in context.outgoing(context.resource.id, "USES_INSTANCE_PROFILE")
    ]
    role_ids = [
        relation.target_id
        for profile_id in profile_ids
        for relation in context.outgoing(profile_id, "HAS_ROLE")
    ]
    for role_id in sorted(set(role_ids)):
        role_node = context.node_by_resource_id.get(role_id)
        if role_node is None:
            continue
        proposals.append(EdgeProposal(
            source_id=context.resource_node.id,
            target_id=role_node.id,
            edge_type="POTENTIAL_CREDENTIAL_ACCESS",
            edge_class="CONDITION",
            traversal_allowed=True,
            source_account_id=context.resource_node.account_id,
            target_account_id=role_node.account_id,
            evidence=_finding_evidence(context),
            assumptions=list(context.finding.assumptions),
        ))
    return proposals


class SemanticAdapterRegistry:
    def __init__(self, adapters: dict[str, Adapter] | None = None):
        self._adapters: dict[str, Adapter] = {
            "internet_to_ec2": internet_to_ec2,
            "potential_metadata_credential_access": potential_metadata_credential_access,
            "public_s3_read": public_s3_read,
            "public_s3_write": public_s3_write,
        }
        if adapters:
            self._adapters.update(adapters)

    def register(self, attack_effect: str, adapter: Adapter) -> None:
        if not isinstance(attack_effect, str) or not attack_effect:
            raise ValueError("attack_effect must be a non-empty string")
        self._adapters[attack_effect] = adapter

    def adapt(self, context: AdapterContext) -> list[EdgeProposal]:
        adapter = self._adapters.get(context.finding.attack_effect or "")
        return adapter(context) if adapter else []

    @staticmethod
    def annotation_edge_type(finding: Finding) -> str:
        if (
            finding.attack_effect in DETECTION_EFFECTS
            or "detection_gap" in finding.tags
            or finding.category.value in {"LOGGING_MONITORING", "THREAT_DETECTION"}
        ):
            return "HAS_DETECTION_GAP"
        return "HAS_FINDING"


__all__ = [
    "AdapterContext",
    "DETECTION_EFFECTS",
    "EdgeProposal",
    "SemanticAdapterRegistry",
]
