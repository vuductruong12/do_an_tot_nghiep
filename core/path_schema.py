from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from core.graph_schema import GraphEdgeClass
from core.schemas import Confidence, SchemaValidationError, Severity, stable_id, utc_now


PATH_SCHEMA_VERSION = "1.0"
PATH_RULE_ID_PATTERN = re.compile(r"^AP-\d{3}$")
SEMVER_PATTERN = re.compile(r"^\d+\.\d+\.\d+$")


class PathStatus(str, Enum):
    CONFIRMED = "CONFIRMED"
    POTENTIAL = "POTENTIAL"
    BLOCKED = "BLOCKED"


def _enum_value(enum_type, value, field_name):
    try:
        return value if isinstance(value, enum_type) else enum_type(str(value).upper())
    except ValueError as exc:
        allowed = ", ".join(item.value for item in enum_type)
        raise SchemaValidationError(
            enum_type.__name__, [f"{field_name} must be one of: {allowed}"]
        ) from exc


def _strings(errors, field_name, value, *, allow_empty=False):
    if not isinstance(value, list) or not all(
        isinstance(item, str) and item.strip() for item in value
    ):
        errors.append(f"{field_name} must be a list of non-empty strings")
        return []
    normalized = sorted(set(value))
    if not allow_empty and not normalized:
        errors.append(f"{field_name} must not be empty")
    return normalized


def _ordered_strings(errors, field_name, value, *, allow_empty=False):
    if not isinstance(value, list) or not all(
        isinstance(item, str) and item.strip() for item in value
    ):
        errors.append(f"{field_name} must be a list of non-empty strings")
        return []
    if not allow_empty and not value:
        errors.append(f"{field_name} must not be empty")
    return list(value)


def _object(errors, field_name, value):
    if not isinstance(value, dict):
        errors.append(f"{field_name} must be an object")
        return
    try:
        json.dumps(value, ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError):
        errors.append(f"{field_name} must contain JSON-serializable values")


def _timestamp(errors, field_name, value):
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
            errors.append(f"{field_name} must be an ISO 8601 UTC timestamp")
    except (TypeError, ValueError):
        errors.append(f"{field_name} must be an ISO 8601 UTC timestamp")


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
class PathTransition:
    from_node_types: list[str]
    edge_types: list[str]
    to_node_types: list[str]
    edge_classes: list[GraphEdgeClass | str]
    id: str | None = None

    def __post_init__(self):
        errors = []
        self.from_node_types = _strings(errors, "from_node_types", self.from_node_types)
        self.edge_types = [
            item.upper() for item in _strings(errors, "edge_types", self.edge_types)
        ]
        self.to_node_types = _strings(errors, "to_node_types", self.to_node_types)
        if not isinstance(self.edge_classes, list):
            errors.append("edge_classes must be a list")
            typed_classes = []
        else:
            typed_classes = [
                _enum_value(GraphEdgeClass, item, "edge_classes")
                for item in self.edge_classes
            ]
        self.edge_classes = sorted(set(typed_classes), key=lambda item: item.value)
        if not self.edge_classes:
            errors.append("edge_classes must not be empty")
        if GraphEdgeClass.ANNOTATION in self.edge_classes:
            errors.append("ANNOTATION edges cannot be used by path transitions")
        expected_id = stable_id(
            "path-transition",
            self.from_node_types,
            self.edge_types,
            self.to_node_types,
            [item.value for item in self.edge_classes],
        )
        if self.id is None:
            self.id = expected_id
        elif self.id != expected_id:
            errors.append(f"id does not match stable path-transition identity; expected '{expected_id}'")
        if errors:
            raise SchemaValidationError("PathTransition", errors)

    def to_dict(self):
        return {
            "id": self.id,
            "from_node_types": list(self.from_node_types),
            "edge_types": list(self.edge_types),
            "to_node_types": list(self.to_node_types),
            "edge_classes": [item.value for item in self.edge_classes],
        }

    @classmethod
    def from_dict(cls, payload):
        values = dict(payload)
        values.setdefault("id", None)
        _check_keys("PathTransition", values, set(cls.__dataclass_fields__))
        return cls(**values)


@dataclass
class PathTarget:
    node_types: list[str]
    tags: dict[str, str] = field(default_factory=dict)
    properties: dict[str, Any] = field(default_factory=dict)
    id: str | None = None

    def __post_init__(self):
        errors = []
        self.node_types = _strings(errors, "node_types", self.node_types)
        if not isinstance(self.tags, dict) or not all(
            isinstance(key, str) and key and isinstance(value, str)
            for key, value in self.tags.items()
        ):
            errors.append("tags must contain non-empty string keys and string values")
        _object(errors, "properties", self.properties)
        expected_id = stable_id(
            "path-target",
            self.node_types,
            json.dumps(self.tags, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
            json.dumps(self.properties, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
        )
        if self.id is None:
            self.id = expected_id
        elif self.id != expected_id:
            errors.append(f"id does not match stable path-target identity; expected '{expected_id}'")
        if errors:
            raise SchemaValidationError("PathTarget", errors)

    def to_dict(self):
        return {
            "id": self.id,
            "node_types": list(self.node_types),
            "tags": dict(self.tags),
            "properties": dict(self.properties),
        }

    @classmethod
    def from_dict(cls, payload):
        values = dict(payload)
        values.setdefault("id", None)
        _check_keys("PathTarget", values, set(cls.__dataclass_fields__))
        return cls(**values)


@dataclass
class PathTemplate:
    path_rule_id: str
    version: str
    name: str
    description: str
    severity: Severity | str
    default_status: PathStatus | str
    transitions: list[PathTransition]
    target: PathTarget
    required_assumptions: list[str] = field(default_factory=list)
    max_depth: int = 6
    max_paths: int = 100
    id: str | None = None
    schema_version: str = PATH_SCHEMA_VERSION

    def __post_init__(self):
        self.severity = _enum_value(Severity, self.severity, "severity")
        self.default_status = _enum_value(PathStatus, self.default_status, "default_status")
        errors = []
        if self.schema_version != PATH_SCHEMA_VERSION:
            errors.append(f"schema_version must be '{PATH_SCHEMA_VERSION}'")
        if not isinstance(self.path_rule_id, str) or not PATH_RULE_ID_PATTERN.fullmatch(self.path_rule_id):
            errors.append("path_rule_id must match AP-NNN")
        if not isinstance(self.version, str) or not SEMVER_PATTERN.fullmatch(self.version):
            errors.append("version must use semantic version N.N.N")
        for name in ("name", "description"):
            if not isinstance(getattr(self, name), str) or not getattr(self, name).strip():
                errors.append(f"{name} must be a non-empty string")
        if not isinstance(self.transitions, list) or not self.transitions or not all(
            isinstance(item, PathTransition) for item in self.transitions
        ):
            errors.append("transitions must be a non-empty list of PathTransition objects")
            typed_transitions = []
        else:
            typed_transitions = self.transitions
        if not isinstance(self.target, PathTarget):
            errors.append("target must be a PathTarget")
        self.required_assumptions = _strings(
            errors, "required_assumptions", self.required_assumptions, allow_empty=True
        )
        if not isinstance(self.max_depth, int) or isinstance(self.max_depth, bool) or self.max_depth < 1:
            errors.append("max_depth must be a positive integer")
        elif typed_transitions and self.max_depth < len(typed_transitions):
            errors.append("max_depth cannot be smaller than transition count")
        if not isinstance(self.max_paths, int) or isinstance(self.max_paths, bool) or self.max_paths < 1:
            errors.append("max_paths must be a positive integer")
        for left, right in zip(typed_transitions, typed_transitions[1:]):
            if not set(left.to_node_types).intersection(right.from_node_types):
                errors.append(
                    f"transition {left.id} cannot continue to transition {right.id}"
                )
        if typed_transitions and isinstance(self.target, PathTarget):
            if not set(typed_transitions[-1].to_node_types).intersection(self.target.node_types):
                errors.append("final transition cannot reach target node type")
        expected_id = stable_id(
            "path-template",
            self.path_rule_id,
            self.version,
            [item.id for item in typed_transitions],
            self.target.id if isinstance(self.target, PathTarget) else None,
        )
        if self.id is None:
            self.id = expected_id
        elif self.id != expected_id:
            errors.append(f"id does not match stable path-template identity; expected '{expected_id}'")
        if errors:
            raise SchemaValidationError("PathTemplate", errors)

    def to_dict(self):
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "path_rule_id": self.path_rule_id,
            "version": self.version,
            "name": self.name,
            "description": self.description,
            "severity": self.severity.value,
            "default_status": self.default_status.value,
            "transitions": [item.to_dict() for item in self.transitions],
            "target": self.target.to_dict(),
            "required_assumptions": list(self.required_assumptions),
            "max_depth": self.max_depth,
            "max_paths": self.max_paths,
        }

    @classmethod
    def from_dict(cls, payload):
        values = dict(payload)
        values.setdefault("id", None)
        _check_keys("PathTemplate", values, set(cls.__dataclass_fields__))
        if not isinstance(values.get("transitions"), list):
            raise SchemaValidationError("PathTemplate", ["transitions must be a list"])
        values["transitions"] = [PathTransition.from_dict(item) for item in values["transitions"]]
        values["target"] = PathTarget.from_dict(values["target"])
        return cls(**values)


@dataclass
class AttackPathResult:
    path_rule_id: str
    path_rule_version: str
    name: str
    severity: Severity | str
    status: PathStatus | str
    account_ids: list[str]
    cross_account: bool
    entry_point: str
    target: str
    path_node_ids: list[str]
    path_edge_ids: list[str]
    contributing_findings: list[str]
    detection_context: list[str]
    explanation: list[str]
    confidence: Confidence | str
    assumptions: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)
    id: str | None = None
    schema_version: str = PATH_SCHEMA_VERSION
    generated_at: str = field(default_factory=utc_now)

    def __post_init__(self):
        self.severity = _enum_value(Severity, self.severity, "severity")
        self.status = _enum_value(PathStatus, self.status, "status")
        self.confidence = _enum_value(Confidence, self.confidence, "confidence")
        errors = []
        if self.schema_version != PATH_SCHEMA_VERSION:
            errors.append(f"schema_version must be '{PATH_SCHEMA_VERSION}'")
        _timestamp(errors, "generated_at", self.generated_at)
        if not isinstance(self.path_rule_id, str) or not PATH_RULE_ID_PATTERN.fullmatch(self.path_rule_id):
            errors.append("path_rule_id must match AP-NNN")
        if not isinstance(self.path_rule_version, str) or not SEMVER_PATTERN.fullmatch(self.path_rule_version):
            errors.append("path_rule_version must use semantic version N.N.N")
        for name in ("name", "entry_point", "target"):
            if not isinstance(getattr(self, name), str) or not getattr(self, name).strip():
                errors.append(f"{name} must be a non-empty string")
        self.account_ids = _strings(errors, "account_ids", self.account_ids)
        for name in ("path_node_ids", "path_edge_ids", "explanation"):
            setattr(
                self,
                name,
                _ordered_strings(errors, name, getattr(self, name)),
            )
        for name in ("contributing_findings", "detection_context", "assumptions"):
            setattr(self, name, _strings(errors, name, getattr(self, name), allow_empty=True))
        if len(self.path_node_ids) < 2:
            errors.append("path_node_ids must contain at least two nodes")
        if len(self.path_edge_ids) != len(self.path_node_ids) - 1:
            errors.append("path_edge_ids must contain exactly len(path_node_ids) - 1 items")
        if self.path_node_ids and self.entry_point != self.path_node_ids[0]:
            errors.append("entry_point must be the first path node")
        if self.path_node_ids and self.target != self.path_node_ids[-1]:
            errors.append("target must be the last path node")
        if len(self.path_node_ids) != len(set(self.path_node_ids)):
            errors.append("path_node_ids cannot contain cycles")
        if not isinstance(self.cross_account, bool):
            errors.append("cross_account must be boolean")
        elif self.cross_account != (len(self.account_ids) > 1):
            errors.append("cross_account must reflect whether account_ids contains multiple accounts")
        _object(errors, "evidence", self.evidence)
        expected_id = stable_id(
            "attack-path",
            self.path_rule_id,
            self.path_rule_version,
            self.path_node_ids,
            self.path_edge_ids,
        )
        if self.id is None:
            self.id = expected_id
        elif self.id != expected_id:
            errors.append(f"id does not match stable attack-path identity; expected '{expected_id}'")
        if errors:
            raise SchemaValidationError("AttackPathResult", errors)

    def to_dict(self):
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "path_rule_id": self.path_rule_id,
            "path_rule_version": self.path_rule_version,
            "name": self.name,
            "severity": self.severity.value,
            "status": self.status.value,
            "account_ids": list(self.account_ids),
            "cross_account": self.cross_account,
            "entry_point": self.entry_point,
            "target": self.target,
            "path_node_ids": list(self.path_node_ids),
            "path_edge_ids": list(self.path_edge_ids),
            "contributing_findings": list(self.contributing_findings),
            "detection_context": list(self.detection_context),
            "explanation": list(self.explanation),
            "confidence": self.confidence.value,
            "assumptions": list(self.assumptions),
            "evidence": dict(self.evidence),
            "generated_at": self.generated_at,
        }

    @classmethod
    def from_dict(cls, payload):
        _check_keys("AttackPathResult", payload, set(cls.__dataclass_fields__))
        return cls(**payload)


def load_path_templates(path: str | Path) -> list[PathTemplate]:
    source = Path(path)
    try:
        with source.open("r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise SchemaValidationError("PathTemplateCatalog", [f"cannot read {source}: {exc}"]) from exc
    _check_keys("PathTemplateCatalog", payload, {"schema_version", "templates"})
    if payload["schema_version"] != PATH_SCHEMA_VERSION:
        raise SchemaValidationError(
            "PathTemplateCatalog", [f"schema_version must be '{PATH_SCHEMA_VERSION}'"]
        )
    if not isinstance(payload["templates"], list) or not payload["templates"]:
        raise SchemaValidationError(
            "PathTemplateCatalog", ["templates must be a non-empty list"]
        )
    templates = [PathTemplate.from_dict(item) for item in payload["templates"]]
    rule_ids = [item.path_rule_id for item in templates]
    if len(rule_ids) != len(set(rule_ids)):
        raise SchemaValidationError("PathTemplateCatalog", ["path_rule_id values must be unique"])
    return sorted(templates, key=lambda item: item.path_rule_id)


__all__ = [
    "PATH_SCHEMA_VERSION",
    "AttackPathResult",
    "PathStatus",
    "PathTarget",
    "PathTemplate",
    "PathTransition",
    "load_path_templates",
]
