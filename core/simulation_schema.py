from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from core.schemas import SchemaValidationError, stable_id, utc_now


SIMULATION_SCHEMA_VERSION = "1.0"


class SimulationOperationType(str, Enum):
    REMOVE_EDGE = "REMOVE_EDGE"
    RESTRICT_NETWORK_INGRESS = "RESTRICT_NETWORK_INGRESS"
    REMOVE_IAM_CAPABILITY = "REMOVE_IAM_CAPABILITY"
    ENABLE_S3_PUBLIC_ACCESS_BLOCK = "ENABLE_S3_PUBLIC_ACCESS_BLOCK"
    REQUIRE_IMDSV2 = "REQUIRE_IMDSV2"
    ENABLE_DETECTION_CONTROL = "ENABLE_DETECTION_CONTROL"


EDGE_TARGET_OPERATIONS = {
    SimulationOperationType.REMOVE_EDGE,
    SimulationOperationType.RESTRICT_NETWORK_INGRESS,
    SimulationOperationType.REMOVE_IAM_CAPABILITY,
}
NODE_TARGET_OPERATIONS = {
    SimulationOperationType.ENABLE_S3_PUBLIC_ACCESS_BLOCK,
    SimulationOperationType.REQUIRE_IMDSV2,
    SimulationOperationType.ENABLE_DETECTION_CONTROL,
}


def _timestamp(errors, field_name, value):
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
            errors.append(f"{field_name} must be an ISO 8601 UTC timestamp")
    except (TypeError, ValueError):
        errors.append(f"{field_name} must be an ISO 8601 UTC timestamp")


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


@dataclass
class SimulationOperation:
    operation_type: SimulationOperationType | str
    target_node_ids: list[str]
    target_edge_ids: list[str]
    parameters: dict[str, Any] = field(default_factory=dict)
    assumptions: list[str] = field(default_factory=list)
    id: str | None = None
    schema_version: str = SIMULATION_SCHEMA_VERSION

    def __post_init__(self):
        try:
            self.operation_type = (
                self.operation_type
                if isinstance(self.operation_type, SimulationOperationType)
                else SimulationOperationType(str(self.operation_type).upper())
            )
        except ValueError as exc:
            raise SchemaValidationError(
                "SimulationOperation",
                ["operation_type is not in the simulation allow-list"],
            ) from exc
        errors = []
        if self.schema_version != SIMULATION_SCHEMA_VERSION:
            errors.append(f"schema_version must be '{SIMULATION_SCHEMA_VERSION}'")
        self.target_node_ids = _strings(
            errors, "target_node_ids", self.target_node_ids, allow_empty=True
        )
        self.target_edge_ids = _strings(
            errors, "target_edge_ids", self.target_edge_ids, allow_empty=True
        )
        if self.operation_type in EDGE_TARGET_OPERATIONS and not self.target_edge_ids:
            errors.append(f"{self.operation_type.value} requires target_edge_ids")
        if self.operation_type in NODE_TARGET_OPERATIONS and not self.target_node_ids:
            errors.append(f"{self.operation_type.value} requires target_node_ids")
        if not isinstance(self.parameters, dict):
            errors.append("parameters must be an object")
            canonical_parameters = "{}"
        else:
            try:
                canonical_parameters = json.dumps(
                    self.parameters,
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                )
            except (TypeError, ValueError):
                errors.append("parameters must contain JSON-serializable values")
                canonical_parameters = "{}"
        self.assumptions = _strings(
            errors, "assumptions", self.assumptions, allow_empty=True
        )
        expected_id = stable_id(
            "simulation-operation",
            self.operation_type.value,
            self.target_node_ids,
            self.target_edge_ids,
            canonical_parameters,
        )
        if self.id is None:
            self.id = expected_id
        elif self.id != expected_id:
            errors.append(
                f"id does not match stable simulation operation identity; expected '{expected_id}'"
            )
        if errors:
            raise SchemaValidationError("SimulationOperation", errors)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "operation_type": self.operation_type.value,
            "target_node_ids": list(self.target_node_ids),
            "target_edge_ids": list(self.target_edge_ids),
            "parameters": dict(self.parameters),
            "assumptions": list(self.assumptions),
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "SimulationOperation":
        _check_keys("SimulationOperation", payload, set(cls.__dataclass_fields__))
        return cls(**payload)


@dataclass
class SimulationPatch:
    base_graph_id: str
    operations: list[SimulationOperation]
    assumptions: list[str] = field(default_factory=list)
    id: str | None = None
    schema_version: str = SIMULATION_SCHEMA_VERSION
    requested_at: str = field(default_factory=utc_now)

    def __post_init__(self):
        errors = []
        if self.schema_version != SIMULATION_SCHEMA_VERSION:
            errors.append(f"schema_version must be '{SIMULATION_SCHEMA_VERSION}'")
        _timestamp(errors, "requested_at", self.requested_at)
        if not isinstance(self.base_graph_id, str) or not self.base_graph_id.strip():
            errors.append("base_graph_id must be a non-empty string")
        if not isinstance(self.operations, list) or not self.operations or not all(
            isinstance(item, SimulationOperation) for item in self.operations
        ):
            errors.append("operations must be a non-empty list of SimulationOperation objects")
            typed_operations = []
        else:
            typed_operations = sorted(self.operations, key=lambda item: item.id)
            if len({item.id for item in typed_operations}) != len(typed_operations):
                errors.append("operations must not contain duplicate IDs")
            self.operations = typed_operations
        self.assumptions = _strings(
            errors, "assumptions", self.assumptions, allow_empty=True
        )
        expected_id = stable_id(
            "simulation-patch",
            self.base_graph_id,
            [item.id for item in typed_operations],
            self.assumptions,
        )
        if self.id is None:
            self.id = expected_id
        elif self.id != expected_id:
            errors.append(
                f"id does not match stable simulation patch identity; expected '{expected_id}'"
            )
        if errors:
            raise SchemaValidationError("SimulationPatch", errors)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "base_graph_id": self.base_graph_id,
            "operations": [item.to_dict() for item in self.operations],
            "assumptions": list(self.assumptions),
            "requested_at": self.requested_at,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "SimulationPatch":
        _check_keys("SimulationPatch", payload, set(cls.__dataclass_fields__))
        values = dict(payload)
        if not isinstance(values.get("operations"), list):
            raise SchemaValidationError("SimulationPatch", ["operations must be a list"])
        values["operations"] = [SimulationOperation.from_dict(item) for item in values["operations"]]
        return cls(**values)


__all__ = [
    "EDGE_TARGET_OPERATIONS",
    "NODE_TARGET_OPERATIONS",
    "SIMULATION_SCHEMA_VERSION",
    "SimulationOperation",
    "SimulationOperationType",
    "SimulationPatch",
]
