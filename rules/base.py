from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from core.finding import build_finding
from core.inventory import InventorySnapshot
from core.schemas import Resource


@dataclass
class RuleOutcome:
    findings: list[dict[str, Any]] = field(default_factory=list)
    status: str = "APPLIED"
    reason: str | None = None

    @classmethod
    def skipped(cls, reason: str) -> "RuleOutcome":
        return cls(status="SKIPPED", reason=reason)


class RuleContext:
    def __init__(self, snapshot: InventorySnapshot):
        self.snapshot = snapshot
        self.resources = snapshot.resources
        self.relationships = snapshot.relationships
        self.by_id = {item.id: item for item in self.resources}
        self.by_type: dict[str, list[Resource]] = {}
        for resource in self.resources:
            self.by_type.setdefault(resource.resource_type, []).append(resource)
        self.collectors = {item.collector: item for item in snapshot.collector_results}

    def resources_of_type(self, resource_type: str) -> list[Resource]:
        return self.by_type.get(resource_type, [])

    def outgoing(self, source_id: str, relationship_type: str | None = None):
        return [
            relationship
            for relationship in self.relationships
            if relationship.source_id == source_id
            and (relationship_type is None or relationship.relationship_type.value == relationship_type)
        ]

    def incoming(self, target_id: str, relationship_type: str | None = None):
        return [
            relationship
            for relationship in self.relationships
            if relationship.target_id == target_id
            and (relationship_type is None or relationship.relationship_type.value == relationship_type)
        ]

    def operation_available(self, collector: str, operation: str, service: str | None = None) -> bool:
        result = self.collectors.get(collector)
        if result is None or result.successful_operations == 0:
            return False
        return not any(
            issue.level.value == "ERROR"
            and issue.operation == operation
            and (service is None or issue.service == service)
            for issue in result.issues
        )

    def collector_available(self, collector: str) -> bool:
        result = self.collectors.get(collector)
        return bool(result and result.successful_operations > 0)


class BaseRule:
    rule_id = "BASE_RULE"
    rule_version = "1.0.0"
    title = "Base rule"
    category = "UNKNOWN"
    severity = "UNKNOWN"
    confidence = "HIGH"
    references: list[str] = []

    def evaluate(self, context: RuleContext) -> RuleOutcome:
        raise NotImplementedError

    def finding(
        self,
        context: RuleContext,
        resource: Resource,
        *,
        description: str,
        evidence: dict[str, Any],
        related_resources=None,
        assumptions=None,
        remediation=None,
        attack_effect=None,
        severity=None,
        confidence=None,
        tags=None,
    ) -> dict[str, Any]:
        return build_finding(
            rule_id=self.rule_id,
            rule_version=self.rule_version,
            title=self.title,
            service=self._service(resource),
            resource_type=resource.resource_type,
            resource_id=resource.resource_id,
            resource_arn=resource.resource_arn,
            resource_name=resource.name,
            account_id=resource.account_id,
            region=resource.region,
            severity=severity or self.severity,
            category=self.category,
            confidence=confidence or self.confidence,
            description=description,
            evidence=evidence,
            related_resources=list(related_resources or []),
            assumptions=list(assumptions or []),
            remediation=remediation,
            references=list(self.references),
            tags=list(tags or []),
            attack_effect=attack_effect,
            observed_at=context.snapshot.observed_at,
        )

    @staticmethod
    def _service(resource: Resource) -> str:
        if resource.resource_type.startswith(("EC2", "SecurityGroup", "NetworkInterface", "Subnet", "RouteTable", "InternetGateway", "VPC")):
            return "EC2"
        if resource.resource_type.startswith("IAM") or resource.resource_type == "ExternalPrincipal":
            return "IAM"
        if resource.resource_type.startswith("S3"):
            return "S3"
        if resource.resource_type.startswith("CloudTrail"):
            return "CLOUDTRAIL"
        if resource.resource_type.startswith("GuardDuty"):
            return "GUARDDUTY"
        return resource.resource_type.upper()
