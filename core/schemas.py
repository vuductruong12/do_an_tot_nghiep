from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, TypeVar


SCHEMA_VERSION = "1.0"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def stable_id(prefix: str, *parts: Any) -> str:
    canonical = json.dumps(parts, ensure_ascii=False, separators=(",", ":"), default=str)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]
    return f"{prefix}-{digest}"


class SchemaValidationError(ValueError):
    def __init__(self, model: str, errors: list[str]):
        self.model = model
        self.errors = errors
        super().__init__(f"Invalid {model}: " + "; ".join(errors))


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"
    UNKNOWN = "UNKNOWN"


class FindingCategory(str, Enum):
    IDENTITY_ACCESS = "IDENTITY_ACCESS"
    NETWORK_EXPOSURE = "NETWORK_EXPOSURE"
    DATA_EXPOSURE = "DATA_EXPOSURE"
    LOGGING_MONITORING = "LOGGING_MONITORING"
    THREAT_DETECTION = "THREAT_DETECTION"
    RESILIENCE = "RESILIENCE"
    TOOLING = "TOOLING"
    UNKNOWN = "UNKNOWN"


class Confidence(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"


class IssueLevel(str, Enum):
    ERROR = "ERROR"
    WARNING = "WARNING"
    INFO = "INFO"


class RelationshipType(str, Enum):
    ATTACHED_TO = "ATTACHED_TO"
    HAS_NETWORK_INTERFACE = "HAS_NETWORK_INTERFACE"
    SECURED_BY = "SECURED_BY"
    IN_SUBNET = "IN_SUBNET"
    USES_ROUTE_TABLE = "USES_ROUTE_TABLE"
    USES_INSTANCE_PROFILE = "USES_INSTANCE_PROFILE"
    HAS_ROLE = "HAS_ROLE"
    ATTACHED_POLICY = "ATTACHED_POLICY"
    INLINE_POLICY = "INLINE_POLICY"
    ASSUMES = "ASSUMES"
    CAN_ASSUME = "CAN_ASSUME"
    CAN_ACCESS = "CAN_ACCESS"
    ALLOWS_NETWORK_ACCESS = "ALLOWS_NETWORK_ACCESS"
    ROUTES_TO = "ROUTES_TO"
    MEMBER_OF = "MEMBER_OF"
    HAS_POLICY = "HAS_POLICY"
    TRUSTS = "TRUSTS"
    EXPOSES = "EXPOSES"
    RELATED_TO = "RELATED_TO"


class PathStatus(str, Enum):
    POTENTIAL = "POTENTIAL"
    CONFIRMED = "CONFIRMED"


class RemediationPriority(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


EnumType = TypeVar("EnumType", bound=Enum)


def _enum_value(enum_type: type[EnumType], value: EnumType | str, field_name: str) -> EnumType:
    try:
        return value if isinstance(value, enum_type) else enum_type(str(value).upper())
    except ValueError as exc:
        allowed = ", ".join(item.value for item in enum_type)
        raise SchemaValidationError(enum_type.__name__, [f"{field_name} must be one of: {allowed}"]) from exc


def _validate_common(model: str, schema_version: str, observed_at: str) -> list[str]:
    errors = []
    if schema_version != SCHEMA_VERSION:
        errors.append(f"schema_version must be '{SCHEMA_VERSION}'")
    try:
        parsed = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
            errors.append("observed_at must be an ISO 8601 UTC timestamp")
    except (AttributeError, TypeError, ValueError):
        errors.append("observed_at must be an ISO 8601 UTC timestamp")
    return errors


def _required_text(errors: list[str], field_name: str, value: Any) -> None:
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{field_name} must be a non-empty string")


def _optional_text(errors: list[str], field_name: str, value: Any) -> None:
    if value is not None and (not isinstance(value, str) or not value.strip()):
        errors.append(f"{field_name} must be null or a non-empty string")


def _string_list(errors: list[str], field_name: str, value: Any) -> None:
    if not isinstance(value, list) or not all(isinstance(item, str) and item.strip() for item in value):
        errors.append(f"{field_name} must be a list of non-empty strings")


def _json_object(errors: list[str], field_name: str, value: Any) -> None:
    if not isinstance(value, dict):
        errors.append(f"{field_name} must be an object")
        return
    try:
        json.dumps(value, ensure_ascii=False)
    except (TypeError, ValueError):
        errors.append(f"{field_name} must contain JSON-serializable values")


def _check_keys(model: str, payload: dict[str, Any], required: set[str], allowed: set[str]) -> None:
    missing = sorted(required - payload.keys())
    unknown = sorted(payload.keys() - allowed)
    errors = []
    if missing:
        errors.append("missing fields: " + ", ".join(missing))
    if unknown:
        errors.append("unknown fields: " + ", ".join(unknown))
    if errors:
        raise SchemaValidationError(model, errors)


def _set_or_validate_id(instance, prefix: str, parts: tuple[Any, ...], errors: list[str]) -> None:
    expected = stable_id(prefix, *parts)
    if instance.id is None:
        instance.id = expected
    elif instance.id != expected:
        errors.append(f"id does not match stable {prefix} identity; expected '{expected}'")


@dataclass
class Remediation:
    title: str
    description: str
    priority: RemediationPriority | str
    actions: list[str]
    references: list[str] = field(default_factory=list)
    automated: bool = False
    id: str | None = None
    schema_version: str = SCHEMA_VERSION
    observed_at: str = field(default_factory=utc_now)

    def __post_init__(self):
        self.priority = _enum_value(RemediationPriority, self.priority, "priority")
        errors = _validate_common("Remediation", self.schema_version, self.observed_at)
        _required_text(errors, "title", self.title)
        _required_text(errors, "description", self.description)
        _string_list(errors, "actions", self.actions)
        _string_list(errors, "references", self.references)
        if not isinstance(self.automated, bool):
            errors.append("automated must be boolean")
        _set_or_validate_id(
            self,
            "remediation",
            (self.title, self.description, self.priority.value, self.actions),
            errors,
        )
        if errors:
            raise SchemaValidationError("Remediation", errors)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "title": self.title,
            "description": self.description,
            "priority": self.priority.value,
            "actions": list(self.actions),
            "references": list(self.references),
            "automated": self.automated,
            "observed_at": self.observed_at,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "Remediation":
        required = {"id", "schema_version", "title", "description", "priority", "actions", "references", "automated", "observed_at"}
        _check_keys("Remediation", payload, required, required)
        return cls(**payload)


@dataclass
class Finding:
    rule_id: str
    rule_version: str
    title: str
    service: str
    resource_type: str
    severity: Severity | str
    category: FindingCategory | str
    confidence: Confidence | str
    description: str
    resource_id: str | None = None
    resource_arn: str | None = None
    account_id: str | None = None
    region: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    related_resources: list[str] = field(default_factory=list)
    assumptions: list[str] = field(default_factory=list)
    remediation: Remediation | None = None
    references: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    attack_effect: str | None = None
    resource_name: str | None = None
    id: str | None = None
    schema_version: str = SCHEMA_VERSION
    observed_at: str = field(default_factory=utc_now)

    def __post_init__(self):
        self.severity = _enum_value(Severity, self.severity, "severity")
        self.category = _enum_value(FindingCategory, self.category, "category")
        self.confidence = _enum_value(Confidence, self.confidence, "confidence")
        errors = _validate_common("Finding", self.schema_version, self.observed_at)
        for name in ("rule_id", "rule_version", "title", "service", "resource_type", "description"):
            _required_text(errors, name, getattr(self, name))
        for name in ("resource_id", "resource_arn", "account_id", "region", "attack_effect", "resource_name"):
            _optional_text(errors, name, getattr(self, name))
        if not self.resource_id and not self.resource_arn and not self.account_id:
            errors.append("one of resource_id, resource_arn, or account_id is required")
        _json_object(errors, "evidence", self.evidence)
        for name in ("related_resources", "assumptions", "references", "tags"):
            _string_list(errors, name, getattr(self, name))
        if self.remediation is not None and not isinstance(self.remediation, Remediation):
            errors.append("remediation must be null or a Remediation object")
        _set_or_validate_id(
            self,
            "finding",
            (
                self.rule_id,
                self.rule_version,
                self.service,
                self.resource_type,
                self.account_id,
                self.region,
                self.resource_arn or self.resource_id,
            ),
            errors,
        )
        if errors:
            raise SchemaValidationError("Finding", errors)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "rule_id": self.rule_id,
            "rule_version": self.rule_version,
            "title": self.title,
            "service": self.service,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "resource_arn": self.resource_arn,
            "resource_name": self.resource_name,
            "account_id": self.account_id,
            "region": self.region,
            "severity": self.severity.value,
            "category": self.category.value,
            "confidence": self.confidence.value,
            "description": self.description,
            "evidence": dict(self.evidence),
            "related_resources": list(self.related_resources),
            "assumptions": list(self.assumptions),
            "remediation": self.remediation.to_dict() if self.remediation else None,
            "references": list(self.references),
            "tags": list(self.tags),
            "attack_effect": self.attack_effect,
            "observed_at": self.observed_at,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "Finding":
        required = set(cls.__dataclass_fields__)
        _check_keys("Finding", payload, required, required)
        values = dict(payload)
        if isinstance(values.get("remediation"), dict):
            values["remediation"] = Remediation.from_dict(values["remediation"])
        return cls(**values)


@dataclass
class Resource:
    resource_type: str
    resource_id: str | None
    resource_arn: str | None
    account_id: str
    region: str
    name: str | None = None
    properties: dict[str, Any] = field(default_factory=dict)
    tags: dict[str, str] = field(default_factory=dict)
    id: str | None = None
    schema_version: str = SCHEMA_VERSION
    observed_at: str = field(default_factory=utc_now)

    def __post_init__(self):
        errors = _validate_common("Resource", self.schema_version, self.observed_at)
        for name in ("resource_type", "account_id", "region"):
            _required_text(errors, name, getattr(self, name))
        for name in ("resource_id", "resource_arn", "name"):
            _optional_text(errors, name, getattr(self, name))
        if not self.resource_id and not self.resource_arn:
            errors.append("resource_id or resource_arn is required")
        _json_object(errors, "properties", self.properties)
        if not isinstance(self.tags, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in self.tags.items()):
            errors.append("tags must be an object containing string keys and values")
        _set_or_validate_id(
            self,
            "resource",
            (self.account_id, self.region, self.resource_type, self.resource_arn or self.resource_id),
            errors,
        )
        if errors:
            raise SchemaValidationError("Resource", errors)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "resource_arn": self.resource_arn,
            "account_id": self.account_id,
            "region": self.region,
            "name": self.name,
            "properties": dict(self.properties),
            "tags": dict(self.tags),
            "observed_at": self.observed_at,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "Resource":
        required = set(cls.__dataclass_fields__)
        _check_keys("Resource", payload, required, required)
        return cls(**payload)


@dataclass
class Relationship:
    source_id: str
    target_id: str
    relationship_type: RelationshipType | str
    account_id: str
    region: str
    confidence: Confidence | str = Confidence.HIGH
    evidence: dict[str, Any] = field(default_factory=dict)
    assumptions: list[str] = field(default_factory=list)
    finding_ids: list[str] = field(default_factory=list)
    id: str | None = None
    schema_version: str = SCHEMA_VERSION
    observed_at: str = field(default_factory=utc_now)

    def __post_init__(self):
        self.relationship_type = _enum_value(RelationshipType, self.relationship_type, "relationship_type")
        self.confidence = _enum_value(Confidence, self.confidence, "confidence")
        errors = _validate_common("Relationship", self.schema_version, self.observed_at)
        for name in ("source_id", "target_id", "account_id", "region"):
            _required_text(errors, name, getattr(self, name))
        if self.source_id == self.target_id:
            errors.append("source_id and target_id must be different")
        _json_object(errors, "evidence", self.evidence)
        for name in ("assumptions", "finding_ids"):
            _string_list(errors, name, getattr(self, name))
        _set_or_validate_id(
            self,
            "relationship",
            (self.account_id, self.region, self.source_id, self.relationship_type.value, self.target_id),
            errors,
        )
        if errors:
            raise SchemaValidationError("Relationship", errors)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "source_id": self.source_id,
            "target_id": self.target_id,
            "relationship_type": self.relationship_type.value,
            "account_id": self.account_id,
            "region": self.region,
            "confidence": self.confidence.value,
            "evidence": dict(self.evidence),
            "assumptions": list(self.assumptions),
            "finding_ids": list(self.finding_ids),
            "observed_at": self.observed_at,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "Relationship":
        required = set(cls.__dataclass_fields__)
        _check_keys("Relationship", payload, required, required)
        return cls(**payload)


@dataclass
class ScanIssue:
    level: IssueLevel | str
    stage: str
    message: str
    plugin: str | None = None
    service: str | None = None
    operation: str | None = None
    error_code: str | None = None
    retryable: bool = False
    id: str | None = None
    schema_version: str = SCHEMA_VERSION
    observed_at: str = field(default_factory=utc_now)

    def __post_init__(self):
        self.level = _enum_value(IssueLevel, self.level, "level")
        errors = _validate_common("ScanIssue", self.schema_version, self.observed_at)
        for name in ("stage", "message"):
            _required_text(errors, name, getattr(self, name))
        for name in ("plugin", "service", "operation", "error_code"):
            _optional_text(errors, name, getattr(self, name))
        if not isinstance(self.retryable, bool):
            errors.append("retryable must be boolean")
        _set_or_validate_id(
            self,
            "issue",
            (self.level.value, self.stage, self.plugin, self.service, self.operation, self.error_code, self.message),
            errors,
        )
        if errors:
            raise SchemaValidationError("ScanIssue", errors)

    @property
    def issue_id(self) -> str:
        return self.id

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "level": self.level.value,
            "stage": self.stage,
            "message": self.message,
            "plugin": self.plugin,
            "service": self.service,
            "operation": self.operation,
            "error_code": self.error_code,
            "retryable": self.retryable,
            "observed_at": self.observed_at,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "ScanIssue":
        required = set(cls.__dataclass_fields__)
        _check_keys("ScanIssue", payload, required, required)
        return cls(**payload)


@dataclass
class AttackPath:
    title: str
    entry_resource_id: str
    target_resource_id: str
    account_id: str
    region: str
    node_ids: list[str]
    relationship_ids: list[str]
    finding_ids: list[str]
    status: PathStatus | str
    confidence: Confidence | str
    assumptions: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)
    references: list[str] = field(default_factory=list)
    id: str | None = None
    schema_version: str = SCHEMA_VERSION
    observed_at: str = field(default_factory=utc_now)

    def __post_init__(self):
        self.status = _enum_value(PathStatus, self.status, "status")
        self.confidence = _enum_value(Confidence, self.confidence, "confidence")
        errors = _validate_common("AttackPath", self.schema_version, self.observed_at)
        for name in ("title", "entry_resource_id", "target_resource_id", "account_id", "region"):
            _required_text(errors, name, getattr(self, name))
        for name in ("node_ids", "relationship_ids", "finding_ids", "assumptions", "references"):
            _string_list(errors, name, getattr(self, name))
        if len(self.node_ids) < 2:
            errors.append("node_ids must contain at least two resources")
        if len(self.relationship_ids) != len(self.node_ids) - 1:
            errors.append("relationship_ids must contain exactly len(node_ids) - 1 items")
        if self.node_ids and self.node_ids[0] != self.entry_resource_id:
            errors.append("entry_resource_id must be the first node")
        if self.node_ids and self.node_ids[-1] != self.target_resource_id:
            errors.append("target_resource_id must be the last node")
        _json_object(errors, "evidence", self.evidence)
        _set_or_validate_id(
            self,
            "attack-path",
            (self.account_id, self.region, self.entry_resource_id, self.target_resource_id, self.node_ids, self.relationship_ids),
            errors,
        )
        if errors:
            raise SchemaValidationError("AttackPath", errors)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "title": self.title,
            "entry_resource_id": self.entry_resource_id,
            "target_resource_id": self.target_resource_id,
            "account_id": self.account_id,
            "region": self.region,
            "node_ids": list(self.node_ids),
            "relationship_ids": list(self.relationship_ids),
            "finding_ids": list(self.finding_ids),
            "status": self.status.value,
            "confidence": self.confidence.value,
            "assumptions": list(self.assumptions),
            "evidence": dict(self.evidence),
            "references": list(self.references),
            "observed_at": self.observed_at,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "AttackPath":
        required = set(cls.__dataclass_fields__)
        _check_keys("AttackPath", payload, required, required)
        return cls(**payload)
