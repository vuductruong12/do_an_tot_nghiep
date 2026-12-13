from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from core.schemas import SchemaValidationError, stable_id, utc_now


DIFF_SCHEMA_VERSION = "1.0"


class ComparisonType(str, Enum):
    SIMULATED = "SIMULATED"
    OBSERVED_BEFORE_AFTER = "OBSERVED_BEFORE_AFTER"


def _timestamp(errors, field_name, value):
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
            errors.append(f"{field_name} must be an ISO 8601 UTC timestamp")
    except (TypeError, ValueError):
        errors.append(f"{field_name} must be an ISO 8601 UTC timestamp")


def _text(errors, field_name, value):
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{field_name} must be a non-empty string")


def _strings(errors, field_name, value, *, allow_empty=False):
    if not isinstance(value, list) or not all(
        isinstance(item, str) and item.strip() for item in value
    ):
        errors.append(f"{field_name} must be a list of non-empty strings")
        return []
    if len(value) != len(set(value)):
        errors.append(f"{field_name} must not contain duplicates")
    normalized = sorted(set(value))
    if not allow_empty and not normalized:
        errors.append(f"{field_name} must not be empty")
    return normalized


def _check_keys(model, payload, expected):
    if not isinstance(payload, dict):
        raise SchemaValidationError(model, ["payload must be an object"])
    missing = sorted(expected - payload.keys())
    unknown = sorted(payload.keys() - expected)
    errors = []
    if missing:
        errors.append("missing fields: " + ", ".join(missing))
    if unknown:
        errors.append("unknown fields: " + ", ".join(unknown))
    if errors:
        raise SchemaValidationError(model, errors)


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


@dataclass
class ChangedEntity:
    entity_id: str
    changed_fields: list[str]
    before: dict[str, Any]
    after: dict[str, Any]
    id: str | None = None
    schema_version: str = DIFF_SCHEMA_VERSION

    def __post_init__(self):
        errors = []
        if self.schema_version != DIFF_SCHEMA_VERSION:
            errors.append(f"schema_version must be '{DIFF_SCHEMA_VERSION}'")
        _text(errors, "entity_id", self.entity_id)
        self.changed_fields = _strings(errors, "changed_fields", self.changed_fields)
        if not isinstance(self.before, dict) or not isinstance(self.after, dict):
            errors.append("before and after must be objects")
            before = after = "{}"
        else:
            try:
                before = _canonical(self.before)
                after = _canonical(self.after)
            except (TypeError, ValueError):
                errors.append("before and after must contain JSON-serializable values")
                before = after = "{}"
            if before == after:
                errors.append("before and after must differ")
            missing_fields = [
                name for name in self.changed_fields
                if self.before.get(name) == self.after.get(name)
            ]
            if missing_fields:
                errors.append(
                    "changed_fields must identify different values: "
                    + ", ".join(missing_fields)
                )
        expected_id = stable_id(
            "changed-entity", self.entity_id, self.changed_fields, before, after
        )
        if self.id is None:
            self.id = expected_id
        elif self.id != expected_id:
            errors.append(f"id does not match stable change identity; expected '{expected_id}'")
        if errors:
            raise SchemaValidationError("ChangedEntity", errors)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "entity_id": self.entity_id,
            "changed_fields": list(self.changed_fields),
            "before": dict(self.before),
            "after": dict(self.after),
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "ChangedEntity":
        _check_keys("ChangedEntity", payload, set(cls.__dataclass_fields__))
        return cls(**payload)


@dataclass
class EntityDiff:
    added_ids: list[str] = field(default_factory=list)
    removed_ids: list[str] = field(default_factory=list)
    changed: list[ChangedEntity] = field(default_factory=list)
    remaining_ids: list[str] = field(default_factory=list)
    id: str | None = None
    schema_version: str = DIFF_SCHEMA_VERSION

    def __post_init__(self):
        errors = []
        if self.schema_version != DIFF_SCHEMA_VERSION:
            errors.append(f"schema_version must be '{DIFF_SCHEMA_VERSION}'")
        self.added_ids = _strings(errors, "added_ids", self.added_ids, allow_empty=True)
        self.removed_ids = _strings(errors, "removed_ids", self.removed_ids, allow_empty=True)
        self.remaining_ids = _strings(errors, "remaining_ids", self.remaining_ids, allow_empty=True)
        if not isinstance(self.changed, list) or not all(
            isinstance(item, ChangedEntity) for item in self.changed
        ):
            errors.append("changed must be a list of ChangedEntity objects")
            changed = []
        else:
            changed = sorted(self.changed, key=lambda item: item.entity_id)
            if len({item.entity_id for item in changed}) != len(changed):
                errors.append("changed must not repeat entity_id")
            self.changed = changed
        added = set(self.added_ids)
        removed = set(self.removed_ids)
        remaining = set(self.remaining_ids)
        if added & removed or added & remaining or removed & remaining:
            errors.append("added_ids, removed_ids and remaining_ids must be disjoint")
        if not {item.entity_id for item in changed}.issubset(remaining):
            errors.append("changed entity IDs must also appear in remaining_ids")
        expected_id = stable_id(
            "entity-diff",
            self.added_ids,
            self.removed_ids,
            [item.id for item in changed],
            self.remaining_ids,
        )
        if self.id is None:
            self.id = expected_id
        elif self.id != expected_id:
            errors.append(f"id does not match stable entity diff identity; expected '{expected_id}'")
        if errors:
            raise SchemaValidationError("EntityDiff", errors)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "added_ids": list(self.added_ids),
            "removed_ids": list(self.removed_ids),
            "changed": [item.to_dict() for item in self.changed],
            "remaining_ids": list(self.remaining_ids),
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "EntityDiff":
        _check_keys("EntityDiff", payload, set(cls.__dataclass_fields__))
        values = dict(payload)
        if not isinstance(values.get("changed"), list):
            raise SchemaValidationError("EntityDiff", ["changed must be a list"])
        values["changed"] = [ChangedEntity.from_dict(item) for item in values["changed"]]
        return cls(**values)


@dataclass
class SnapshotDiff:
    base_snapshot_ids: list[str]
    target_snapshot_ids: list[str]
    resources: EntityDiff
    findings: EntityDiff
    id: str | None = None
    schema_version: str = DIFF_SCHEMA_VERSION
    generated_at: str = field(default_factory=utc_now)

    def __post_init__(self):
        errors = []
        if self.schema_version != DIFF_SCHEMA_VERSION:
            errors.append(f"schema_version must be '{DIFF_SCHEMA_VERSION}'")
        _timestamp(errors, "generated_at", self.generated_at)
        self.base_snapshot_ids = _strings(errors, "base_snapshot_ids", self.base_snapshot_ids)
        self.target_snapshot_ids = _strings(errors, "target_snapshot_ids", self.target_snapshot_ids)
        if not isinstance(self.resources, EntityDiff):
            errors.append("resources must be an EntityDiff")
        if not isinstance(self.findings, EntityDiff):
            errors.append("findings must be an EntityDiff")
        expected_id = stable_id(
            "snapshot-diff",
            self.base_snapshot_ids,
            self.target_snapshot_ids,
            self.resources.id if isinstance(self.resources, EntityDiff) else None,
            self.findings.id if isinstance(self.findings, EntityDiff) else None,
        )
        if self.id is None:
            self.id = expected_id
        elif self.id != expected_id:
            errors.append(f"id does not match stable snapshot diff identity; expected '{expected_id}'")
        if errors:
            raise SchemaValidationError("SnapshotDiff", errors)

    def to_dict(self):
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "base_snapshot_ids": list(self.base_snapshot_ids),
            "target_snapshot_ids": list(self.target_snapshot_ids),
            "resources": self.resources.to_dict(),
            "findings": self.findings.to_dict(),
            "generated_at": self.generated_at,
        }

    @classmethod
    def from_dict(cls, payload):
        _check_keys("SnapshotDiff", payload, set(cls.__dataclass_fields__))
        values = dict(payload)
        values["resources"] = EntityDiff.from_dict(values["resources"])
        values["findings"] = EntityDiff.from_dict(values["findings"])
        return cls(**values)


@dataclass
class GraphDiff:
    base_graph_id: str
    target_graph_id: str
    nodes: EntityDiff
    edges: EntityDiff
    id: str | None = None
    schema_version: str = DIFF_SCHEMA_VERSION
    generated_at: str = field(default_factory=utc_now)

    def __post_init__(self):
        errors = []
        if self.schema_version != DIFF_SCHEMA_VERSION:
            errors.append(f"schema_version must be '{DIFF_SCHEMA_VERSION}'")
        _timestamp(errors, "generated_at", self.generated_at)
        _text(errors, "base_graph_id", self.base_graph_id)
        _text(errors, "target_graph_id", self.target_graph_id)
        if not isinstance(self.nodes, EntityDiff):
            errors.append("nodes must be an EntityDiff")
        if not isinstance(self.edges, EntityDiff):
            errors.append("edges must be an EntityDiff")
        expected_id = stable_id(
            "graph-diff",
            self.base_graph_id,
            self.target_graph_id,
            self.nodes.id if isinstance(self.nodes, EntityDiff) else None,
            self.edges.id if isinstance(self.edges, EntityDiff) else None,
        )
        if self.id is None:
            self.id = expected_id
        elif self.id != expected_id:
            errors.append(f"id does not match stable graph diff identity; expected '{expected_id}'")
        if errors:
            raise SchemaValidationError("GraphDiff", errors)

    def to_dict(self):
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "base_graph_id": self.base_graph_id,
            "target_graph_id": self.target_graph_id,
            "nodes": self.nodes.to_dict(),
            "edges": self.edges.to_dict(),
            "generated_at": self.generated_at,
        }

    @classmethod
    def from_dict(cls, payload):
        _check_keys("GraphDiff", payload, set(cls.__dataclass_fields__))
        values = dict(payload)
        values["nodes"] = EntityDiff.from_dict(values["nodes"])
        values["edges"] = EntityDiff.from_dict(values["edges"])
        return cls(**values)


@dataclass
class PathDiff:
    base_graph_id: str
    target_graph_id: str
    paths: EntityDiff
    id: str | None = None
    schema_version: str = DIFF_SCHEMA_VERSION
    generated_at: str = field(default_factory=utc_now)

    def __post_init__(self):
        errors = []
        if self.schema_version != DIFF_SCHEMA_VERSION:
            errors.append(f"schema_version must be '{DIFF_SCHEMA_VERSION}'")
        _timestamp(errors, "generated_at", self.generated_at)
        _text(errors, "base_graph_id", self.base_graph_id)
        _text(errors, "target_graph_id", self.target_graph_id)
        if not isinstance(self.paths, EntityDiff):
            errors.append("paths must be an EntityDiff")
        expected_id = stable_id(
            "path-diff",
            self.base_graph_id,
            self.target_graph_id,
            self.paths.id if isinstance(self.paths, EntityDiff) else None,
        )
        if self.id is None:
            self.id = expected_id
        elif self.id != expected_id:
            errors.append(f"id does not match stable path diff identity; expected '{expected_id}'")
        if errors:
            raise SchemaValidationError("PathDiff", errors)

    def to_dict(self):
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "base_graph_id": self.base_graph_id,
            "target_graph_id": self.target_graph_id,
            "paths": self.paths.to_dict(),
            "generated_at": self.generated_at,
        }

    @classmethod
    def from_dict(cls, payload):
        _check_keys("PathDiff", payload, set(cls.__dataclass_fields__))
        values = dict(payload)
        values["paths"] = EntityDiff.from_dict(values["paths"])
        return cls(**values)


@dataclass
class Comparison:
    comparison_type: ComparisonType | str
    base_graph_id: str
    target_graph_id: str
    graph_diff: GraphDiff
    path_diff: PathDiff
    risk_before: int
    risk_after: int
    risk_delta: int
    snapshot_diff: SnapshotDiff | None = None
    assumptions: list[str] = field(default_factory=list)
    id: str | None = None
    schema_version: str = DIFF_SCHEMA_VERSION
    generated_at: str = field(default_factory=utc_now)

    def __post_init__(self):
        try:
            self.comparison_type = (
                self.comparison_type
                if isinstance(self.comparison_type, ComparisonType)
                else ComparisonType(str(self.comparison_type).upper())
            )
        except ValueError as exc:
            raise SchemaValidationError(
                "Comparison",
                ["comparison_type must be SIMULATED or OBSERVED_BEFORE_AFTER"],
            ) from exc
        errors = []
        if self.schema_version != DIFF_SCHEMA_VERSION:
            errors.append(f"schema_version must be '{DIFF_SCHEMA_VERSION}'")
        _timestamp(errors, "generated_at", self.generated_at)
        _text(errors, "base_graph_id", self.base_graph_id)
        _text(errors, "target_graph_id", self.target_graph_id)
        if not isinstance(self.graph_diff, GraphDiff):
            errors.append("graph_diff must be a GraphDiff")
        if not isinstance(self.path_diff, PathDiff):
            errors.append("path_diff must be a PathDiff")
        if self.snapshot_diff is not None and not isinstance(self.snapshot_diff, SnapshotDiff):
            errors.append("snapshot_diff must be null or a SnapshotDiff")
        if self.comparison_type == ComparisonType.OBSERVED_BEFORE_AFTER and self.snapshot_diff is None:
            errors.append("OBSERVED_BEFORE_AFTER requires snapshot_diff")
        for name in ("risk_before", "risk_after"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 100:
                errors.append(f"{name} must be an integer from 0 to 100")
        if not isinstance(self.risk_delta, int) or isinstance(self.risk_delta, bool):
            errors.append("risk_delta must be an integer")
        elif isinstance(self.risk_before, int) and isinstance(self.risk_after, int):
            expected_delta = self.risk_after - self.risk_before
            if self.risk_delta != expected_delta:
                errors.append(f"risk_delta must equal risk_after - risk_before ({expected_delta})")
        self.assumptions = _strings(
            errors, "assumptions", self.assumptions, allow_empty=True
        )
        if isinstance(self.graph_diff, GraphDiff) and (
            self.graph_diff.base_graph_id != self.base_graph_id
            or self.graph_diff.target_graph_id != self.target_graph_id
        ):
            errors.append("graph_diff graph IDs must match comparison graph IDs")
        if isinstance(self.path_diff, PathDiff) and (
            self.path_diff.base_graph_id != self.base_graph_id
            or self.path_diff.target_graph_id != self.target_graph_id
        ):
            errors.append("path_diff graph IDs must match comparison graph IDs")
        expected_id = stable_id(
            "comparison",
            self.comparison_type.value,
            self.base_graph_id,
            self.target_graph_id,
            self.snapshot_diff.id if isinstance(self.snapshot_diff, SnapshotDiff) else None,
            self.graph_diff.id if isinstance(self.graph_diff, GraphDiff) else None,
            self.path_diff.id if isinstance(self.path_diff, PathDiff) else None,
        )
        if self.id is None:
            self.id = expected_id
        elif self.id != expected_id:
            errors.append(f"id does not match stable comparison identity; expected '{expected_id}'")
        if errors:
            raise SchemaValidationError("Comparison", errors)

    def to_dict(self):
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "comparison_type": self.comparison_type.value,
            "base_graph_id": self.base_graph_id,
            "target_graph_id": self.target_graph_id,
            "snapshot_diff": self.snapshot_diff.to_dict() if self.snapshot_diff else None,
            "graph_diff": self.graph_diff.to_dict(),
            "path_diff": self.path_diff.to_dict(),
            "risk_before": self.risk_before,
            "risk_after": self.risk_after,
            "risk_delta": self.risk_delta,
            "assumptions": list(self.assumptions),
            "generated_at": self.generated_at,
        }

    @classmethod
    def from_dict(cls, payload):
        _check_keys("Comparison", payload, set(cls.__dataclass_fields__))
        values = dict(payload)
        if isinstance(values.get("snapshot_diff"), dict):
            values["snapshot_diff"] = SnapshotDiff.from_dict(values["snapshot_diff"])
        values["graph_diff"] = GraphDiff.from_dict(values["graph_diff"])
        values["path_diff"] = PathDiff.from_dict(values["path_diff"])
        return cls(**values)


__all__ = [
    "ChangedEntity",
    "Comparison",
    "ComparisonType",
    "DIFF_SCHEMA_VERSION",
    "EntityDiff",
    "GraphDiff",
    "PathDiff",
    "SnapshotDiff",
]
