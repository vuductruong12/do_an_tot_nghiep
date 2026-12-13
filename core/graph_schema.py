from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, TypeVar

from core.schemas import Confidence, SchemaValidationError, stable_id, utc_now


GRAPH_SCHEMA_VERSION = "1.0"


class CapabilityAccess(str, Enum):
    READ = "READ"
    WRITE = "WRITE"
    LIST = "LIST"
    ASSUME = "ASSUME"
    PASS_ROLE = "PASS_ROLE"
    ADMIN = "ADMIN"


class GraphEdgeClass(str, Enum):
    STRUCTURAL = "STRUCTURAL"
    NETWORK = "NETWORK"
    PERMISSION = "PERMISSION"
    CONDITION = "CONDITION"
    ANNOTATION = "ANNOTATION"


EnumType = TypeVar("EnumType", bound=Enum)


def _enum_value(enum_type: type[EnumType], value: EnumType | str, field_name: str) -> EnumType:
    try:
        return value if isinstance(value, enum_type) else enum_type(str(value).upper())
    except ValueError as exc:
        allowed = ", ".join(item.value for item in enum_type)
        raise SchemaValidationError(
            enum_type.__name__, [f"{field_name} must be one of: {allowed}"]
        ) from exc


def _validate_timestamp(errors: list[str], field_name: str, value: Any) -> None:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
            errors.append(f"{field_name} must be an ISO 8601 UTC timestamp")
    except (TypeError, ValueError):
        errors.append(f"{field_name} must be an ISO 8601 UTC timestamp")


def _validate_common(model: str, schema_version: str, observed_at: str) -> list[str]:
    errors = []
    if schema_version != GRAPH_SCHEMA_VERSION:
        errors.append(f"schema_version must be '{GRAPH_SCHEMA_VERSION}'")
    _validate_timestamp(errors, "observed_at", observed_at)
    return errors


def _required_text(errors: list[str], field_name: str, value: Any) -> None:
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{field_name} must be a non-empty string")


def _optional_text(errors: list[str], field_name: str, value: Any) -> None:
    if value is not None and (not isinstance(value, str) or not value.strip()):
        errors.append(f"{field_name} must be null or a non-empty string")


def _json_object(errors: list[str], field_name: str, value: Any) -> None:
    if not isinstance(value, dict):
        errors.append(f"{field_name} must be an object")
        return
    try:
        json.dumps(value, ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError):
        errors.append(f"{field_name} must contain JSON-serializable values")


def _normalized_strings(
    errors: list[str],
    field_name: str,
    value: Any,
    *,
    allow_empty: bool = True,
) -> list[str]:
    if not isinstance(value, list) or not all(
        isinstance(item, str) and item.strip() for item in value
    ):
        errors.append(f"{field_name} must be a list of non-empty strings")
        return []
    normalized = sorted(set(value))
    if not allow_empty and not normalized:
        errors.append(f"{field_name} must not be empty")
    return normalized


def _check_keys(model: str, payload: dict[str, Any], expected: set[str]) -> None:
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


def _canonical_object(value: dict[str, Any]) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


@dataclass
class Capability:
    principal_id: str
    service: str
    actions: list[str]
    access: list[CapabilityAccess | str]
    resource_patterns: list[str]
    source_policy_ids: list[str] = field(default_factory=list)
    source_finding_ids: list[str] = field(default_factory=list)
    confidence: Confidence | str = Confidence.HIGH
    assumptions: list[str] = field(default_factory=list)
    conditions: dict[str, Any] = field(default_factory=dict)
    source_snapshot_ids: list[str] = field(default_factory=list)
    id: str | None = None
    schema_version: str = GRAPH_SCHEMA_VERSION
    observed_at: str = field(default_factory=utc_now)

    def __post_init__(self):
        self.confidence = _enum_value(Confidence, self.confidence, "confidence")
        if not isinstance(self.access, list):
            raise SchemaValidationError(
                "Capability", ["access must be a list of capability access values"]
            )
        self.access = [_enum_value(CapabilityAccess, item, "access") for item in self.access]
        errors = _validate_common("Capability", self.schema_version, self.observed_at)
        _required_text(errors, "principal_id", self.principal_id)
        _required_text(errors, "service", self.service)
        if isinstance(self.service, str):
            self.service = self.service.lower()
        self.actions = _normalized_strings(errors, "actions", self.actions, allow_empty=False)
        self.actions = sorted({item.lower() for item in self.actions})
        self.resource_patterns = _normalized_strings(
            errors, "resource_patterns", self.resource_patterns, allow_empty=False
        )
        self.source_policy_ids = _normalized_strings(
            errors, "source_policy_ids", self.source_policy_ids, allow_empty=False
        )
        self.source_finding_ids = _normalized_strings(
            errors, "source_finding_ids", self.source_finding_ids
        )
        self.assumptions = _normalized_strings(errors, "assumptions", self.assumptions)
        self.source_snapshot_ids = _normalized_strings(
            errors, "source_snapshot_ids", self.source_snapshot_ids, allow_empty=False
        )
        self.access = sorted(set(self.access), key=lambda item: item.value)
        if not self.access:
            errors.append("access must not be empty")
        _json_object(errors, "conditions", self.conditions)
        canonical_conditions = _canonical_object(self.conditions) if isinstance(self.conditions, dict) else "{}"
        expected_id = stable_id(
            "capability",
            self.principal_id,
            self.service,
            self.actions,
            [item.value for item in self.access],
            self.resource_patterns,
            canonical_conditions,
        )
        if self.id is None:
            self.id = expected_id
        elif self.id != expected_id:
            errors.append(f"id does not match stable capability identity; expected '{expected_id}'")
        if errors:
            raise SchemaValidationError("Capability", errors)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "principal_id": self.principal_id,
            "service": self.service,
            "actions": list(self.actions),
            "access": [item.value for item in self.access],
            "resource_patterns": list(self.resource_patterns),
            "source_policy_ids": list(self.source_policy_ids),
            "source_finding_ids": list(self.source_finding_ids),
            "confidence": self.confidence.value,
            "assumptions": list(self.assumptions),
            "conditions": dict(self.conditions),
            "source_snapshot_ids": list(self.source_snapshot_ids),
            "observed_at": self.observed_at,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "Capability":
        values = dict(payload)
        # M05.1 artifacts predate explicit policy provenance. They remain readable,
        # but new capabilities must always contain at least one source policy.
        values.setdefault("source_policy_ids", ["legacy:unknown-policy"])
        _check_keys("Capability", values, set(cls.__dataclass_fields__))
        return cls(**values)


@dataclass
class GraphNode:
    provider: str
    partition: str
    node_type: str
    resource_id: str | None
    resource_arn: str | None
    account_id: str | None
    region: str
    name: str | None = None
    properties: dict[str, Any] = field(default_factory=dict)
    tags: dict[str, str] = field(default_factory=dict)
    source_snapshot_ids: list[str] = field(default_factory=list)
    id: str | None = None
    schema_version: str = GRAPH_SCHEMA_VERSION
    observed_at: str = field(default_factory=utc_now)

    def __post_init__(self):
        errors = _validate_common("GraphNode", self.schema_version, self.observed_at)
        for field_name in ("provider", "partition", "node_type", "region"):
            _required_text(errors, field_name, getattr(self, field_name))
        if isinstance(self.provider, str):
            self.provider = self.provider.upper()
        if isinstance(self.partition, str):
            self.partition = self.partition.lower()
        for field_name in ("resource_id", "resource_arn", "account_id", "name"):
            _optional_text(errors, field_name, getattr(self, field_name))
        if not self.resource_id and not self.resource_arn:
            errors.append("resource_id or resource_arn is required")
        if self.node_type != "Internet" and not self.account_id:
            errors.append("account_id is required for non-Internet nodes")
        _json_object(errors, "properties", self.properties)
        if not isinstance(self.tags, dict) or not all(
            isinstance(key, str) and isinstance(value, str)
            for key, value in self.tags.items()
        ):
            errors.append("tags must be an object containing string keys and values")
        self.source_snapshot_ids = _normalized_strings(
            errors, "source_snapshot_ids", self.source_snapshot_ids, allow_empty=False
        )
        expected_id = stable_id(
            "graph-node",
            self.provider,
            self.partition,
            self.account_id,
            self.region,
            self.node_type,
            self.resource_arn or self.resource_id,
        )
        if self.id is None:
            self.id = expected_id
        elif self.id != expected_id:
            errors.append(f"id does not match stable graph-node identity; expected '{expected_id}'")
        if errors:
            raise SchemaValidationError("GraphNode", errors)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "provider": self.provider,
            "partition": self.partition,
            "node_type": self.node_type,
            "resource_id": self.resource_id,
            "resource_arn": self.resource_arn,
            "account_id": self.account_id,
            "region": self.region,
            "name": self.name,
            "properties": dict(self.properties),
            "tags": dict(self.tags),
            "source_snapshot_ids": list(self.source_snapshot_ids),
            "observed_at": self.observed_at,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "GraphNode":
        _check_keys("GraphNode", payload, set(cls.__dataclass_fields__))
        return cls(**payload)


@dataclass
class GraphEdge:
    source_id: str
    target_id: str
    edge_type: str
    edge_class: GraphEdgeClass | str
    source_account_id: str | None
    target_account_id: str | None
    cross_account: bool = False
    traversal_allowed: bool = False
    finding_ids: list[str] = field(default_factory=list)
    capability_ids: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)
    assumptions: list[str] = field(default_factory=list)
    confidence: Confidence | str = Confidence.HIGH
    source_snapshot_ids: list[str] = field(default_factory=list)
    id: str | None = None
    schema_version: str = GRAPH_SCHEMA_VERSION
    observed_at: str = field(default_factory=utc_now)

    def __post_init__(self):
        self.edge_class = _enum_value(GraphEdgeClass, self.edge_class, "edge_class")
        self.confidence = _enum_value(Confidence, self.confidence, "confidence")
        errors = _validate_common("GraphEdge", self.schema_version, self.observed_at)
        for field_name in ("source_id", "target_id", "edge_type"):
            _required_text(errors, field_name, getattr(self, field_name))
        if isinstance(self.edge_type, str):
            self.edge_type = self.edge_type.upper()
        for field_name in ("source_account_id", "target_account_id"):
            _optional_text(errors, field_name, getattr(self, field_name))
        if self.source_id == self.target_id:
            errors.append("source_id and target_id must be different")
        if not isinstance(self.cross_account, bool):
            errors.append("cross_account must be boolean")
        if not isinstance(self.traversal_allowed, bool):
            errors.append("traversal_allowed must be boolean")
        if self.edge_class == GraphEdgeClass.ANNOTATION and self.traversal_allowed is not False:
            errors.append("ANNOTATION edges must have traversal_allowed=false")
        accounts_known = self.source_account_id is not None and self.target_account_id is not None
        accounts_differ = accounts_known and self.source_account_id != self.target_account_id
        if self.cross_account and (not accounts_known or not accounts_differ):
            errors.append("cross_account=true requires two different account IDs")
        if not self.cross_account and accounts_differ:
            errors.append("different source/target account IDs require cross_account=true")
        self.finding_ids = _normalized_strings(errors, "finding_ids", self.finding_ids)
        self.capability_ids = _normalized_strings(errors, "capability_ids", self.capability_ids)
        self.assumptions = _normalized_strings(errors, "assumptions", self.assumptions)
        self.source_snapshot_ids = _normalized_strings(
            errors, "source_snapshot_ids", self.source_snapshot_ids, allow_empty=False
        )
        _json_object(errors, "evidence", self.evidence)
        expected_id = stable_id(
            "graph-edge",
            self.source_id,
            self.target_id,
            self.edge_type,
            self.edge_class.value,
            self.source_account_id,
            self.target_account_id,
        )
        if self.id is None:
            self.id = expected_id
        elif self.id != expected_id:
            errors.append(f"id does not match stable graph-edge identity; expected '{expected_id}'")
        if errors:
            raise SchemaValidationError("GraphEdge", errors)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "source_id": self.source_id,
            "target_id": self.target_id,
            "edge_type": self.edge_type,
            "edge_class": self.edge_class.value,
            "source_account_id": self.source_account_id,
            "target_account_id": self.target_account_id,
            "cross_account": self.cross_account,
            "traversal_allowed": self.traversal_allowed,
            "finding_ids": list(self.finding_ids),
            "capability_ids": list(self.capability_ids),
            "evidence": dict(self.evidence),
            "assumptions": list(self.assumptions),
            "confidence": self.confidence.value,
            "source_snapshot_ids": list(self.source_snapshot_ids),
            "observed_at": self.observed_at,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "GraphEdge":
        _check_keys("GraphEdge", payload, set(cls.__dataclass_fields__))
        return cls(**payload)


@dataclass
class GraphDocument:
    source_snapshot_ids: list[str]
    account_ids: list[str]
    regions: list[str]
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    coverage: dict[str, Any]
    summary: dict[str, Any]
    graph_id: str | None = None
    schema_version: str = GRAPH_SCHEMA_VERSION
    generated_at: str = field(default_factory=utc_now)

    def __post_init__(self):
        errors = []
        if self.schema_version != GRAPH_SCHEMA_VERSION:
            errors.append(f"schema_version must be '{GRAPH_SCHEMA_VERSION}'")
        _validate_timestamp(errors, "generated_at", self.generated_at)
        self.source_snapshot_ids = _normalized_strings(
            errors, "source_snapshot_ids", self.source_snapshot_ids, allow_empty=False
        )
        self.account_ids = _normalized_strings(errors, "account_ids", self.account_ids)
        self.regions = _normalized_strings(errors, "regions", self.regions)
        nodes_valid = isinstance(self.nodes, list) and all(
            isinstance(item, GraphNode) for item in self.nodes
        )
        edges_valid = isinstance(self.edges, list) and all(
            isinstance(item, GraphEdge) for item in self.edges
        )
        if not nodes_valid:
            errors.append("nodes must be a list of GraphNode objects")
        if not edges_valid:
            errors.append("edges must be a list of GraphEdge objects")
        _json_object(errors, "coverage", self.coverage)
        _json_object(errors, "summary", self.summary)

        typed_nodes = self.nodes if nodes_valid else []
        typed_edges = self.edges if edges_valid else []
        node_ids = [item.id for item in typed_nodes]
        edge_ids = [item.id for item in typed_edges]
        if len(node_ids) != len(set(node_ids)):
            errors.append("nodes contain duplicate IDs")
        if len(edge_ids) != len(set(edge_ids)):
            errors.append("edges contain duplicate IDs")

        node_index = {item.id: item for item in typed_nodes}
        for edge in typed_edges:
            source = node_index.get(edge.source_id)
            target = node_index.get(edge.target_id)
            if source is None:
                errors.append(f"edge {edge.id} has missing source {edge.source_id}")
            if target is None:
                errors.append(f"edge {edge.id} has missing target {edge.target_id}")
            if source and edge.source_account_id and source.account_id != edge.source_account_id:
                errors.append(f"edge {edge.id} source_account_id does not match source node")
            if target and edge.target_account_id and target.account_id != edge.target_account_id:
                errors.append(f"edge {edge.id} target_account_id does not match target node")

        node_accounts = {item.account_id for item in typed_nodes if item.account_id}
        if not node_accounts.issubset(set(self.account_ids)):
            errors.append("account_ids must include every node account_id")
        node_regions = {item.region for item in typed_nodes if item.region != "global"}
        if not node_regions.issubset(set(self.regions)):
            errors.append("regions must include every non-global node region")
        if isinstance(self.summary, dict):
            if "node_count" in self.summary and self.summary.get("node_count") != len(typed_nodes):
                errors.append("summary.node_count does not match nodes")
            if "edge_count" in self.summary and self.summary.get("edge_count") != len(typed_edges):
                errors.append("summary.edge_count does not match edges")

        expected_id = stable_id("graph", sorted(node_ids), sorted(edge_ids))
        if self.graph_id is None:
            self.graph_id = expected_id
        elif self.graph_id != expected_id:
            errors.append(f"graph_id does not match stable graph identity; expected '{expected_id}'")
        if errors:
            raise SchemaValidationError("GraphDocument", errors)

    @property
    def id(self) -> str:
        return self.graph_id

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "graph_id": self.graph_id,
            "generated_at": self.generated_at,
            "source_snapshot_ids": list(self.source_snapshot_ids),
            "account_ids": list(self.account_ids),
            "regions": list(self.regions),
            "nodes": [item.to_dict() for item in sorted(self.nodes, key=lambda item: item.id)],
            "edges": [item.to_dict() for item in sorted(self.edges, key=lambda item: item.id)],
            "coverage": dict(self.coverage),
            "summary": dict(self.summary),
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "GraphDocument":
        expected = {
            "schema_version",
            "graph_id",
            "generated_at",
            "source_snapshot_ids",
            "account_ids",
            "regions",
            "nodes",
            "edges",
            "coverage",
            "summary",
        }
        _check_keys("GraphDocument", payload, expected)
        values = dict(payload)
        if not isinstance(values["nodes"], list):
            raise SchemaValidationError("GraphDocument", ["nodes must be a list"])
        if not isinstance(values["edges"], list):
            raise SchemaValidationError("GraphDocument", ["edges must be a list"])
        values["nodes"] = [GraphNode.from_dict(item) for item in values["nodes"]]
        values["edges"] = [GraphEdge.from_dict(item) for item in values["edges"]]
        return cls(**values)


__all__ = [
    "GRAPH_SCHEMA_VERSION",
    "Capability",
    "CapabilityAccess",
    "GraphDocument",
    "GraphEdge",
    "GraphEdgeClass",
    "GraphNode",
]
