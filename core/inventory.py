from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from core.runtime import ScanContext, ScanIssue, ScanStatus
from core.schemas import Relationship, Resource, SchemaValidationError, utc_now


@dataclass
class CollectorResult:
    collector: str
    resources: list[Resource] = field(default_factory=list)
    relationships: list[Relationship] = field(default_factory=list)
    issues: list[ScanIssue] = field(default_factory=list)
    attempted_operations: int = 0
    successful_operations: int = 0

    @property
    def status(self) -> ScanStatus:
        if self.attempted_operations and self.successful_operations == 0:
            return ScanStatus.FAILED
        if self.issues:
            return ScanStatus.PARTIAL
        return ScanStatus.SUCCESS

    def manifest_entry(self) -> dict[str, Any]:
        return {
            "collector": self.collector,
            "status": self.status.value,
            "resource_count": len(self.resources),
            "relationship_count": len(self.relationships),
            "issue_count": len(self.issues),
            "attempted_operations": self.attempted_operations,
            "successful_operations": self.successful_operations,
        }


@dataclass
class InventorySnapshot:
    context: ScanContext
    collector_results: list[CollectorResult]
    observed_at: str = field(default_factory=utc_now)

    @property
    def resources(self) -> list[Resource]:
        unique: dict[str, Resource] = {}
        for result in self.collector_results:
            for resource in result.resources:
                existing = unique.get(resource.id)
                if existing is None:
                    unique[resource.id] = resource
                    continue
                existing.properties.update(
                    {key: value for key, value in resource.properties.items() if value is not None}
                )
                existing.tags.update(resource.tags)
                existing.resource_arn = existing.resource_arn or resource.resource_arn
                existing.name = existing.name or resource.name
        return list(unique.values())

    @property
    def relationships(self) -> list[Relationship]:
        unique: dict[str, Relationship] = {}
        for result in self.collector_results:
            for relationship in result.relationships:
                unique.setdefault(relationship.id, relationship)
        return list(unique.values())

    @property
    def issues(self) -> list[ScanIssue]:
        return [issue for result in self.collector_results for issue in result.issues]

    @property
    def status(self) -> ScanStatus:
        statuses = [result.status for result in self.collector_results]
        if statuses and all(status == ScanStatus.FAILED for status in statuses):
            return ScanStatus.FAILED
        if any(status in {ScanStatus.PARTIAL, ScanStatus.FAILED} for status in statuses):
            return ScanStatus.PARTIAL
        return ScanStatus.SUCCESS

    def validate_references(self) -> None:
        resource_ids = {resource.id for resource in self.resources}
        errors = []
        for relationship in self.relationships:
            if relationship.source_id not in resource_ids:
                errors.append(f"relationship {relationship.id} has missing source {relationship.source_id}")
            if relationship.target_id not in resource_ids:
                errors.append(f"relationship {relationship.id} has missing target {relationship.target_id}")
        if errors:
            raise SchemaValidationError("InventorySnapshot", errors)

    def resources_as_dicts(self) -> list[dict[str, Any]]:
        return [resource.to_dict() for resource in self.resources]

    def relationships_as_dicts(self) -> list[dict[str, Any]]:
        self.validate_references()
        return [relationship.to_dict() for relationship in self.relationships]

    def issues_as_dicts(self) -> list[dict[str, Any]]:
        return [issue.to_dict() for issue in self.issues]

    def manifest(self) -> dict[str, Any]:
        self.validate_references()
        return {
            "schema_version": "1.0",
            "status": self.status.value,
            "observed_at": self.observed_at,
            "context": self.context.to_dict(),
            "resource_count": len(self.resources),
            "relationship_count": len(self.relationships),
            "issue_count": len(self.issues),
            "collectors": [result.manifest_entry() for result in self.collector_results],
        }
