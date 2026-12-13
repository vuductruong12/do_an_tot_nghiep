from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from core.schemas import SchemaValidationError, Severity, stable_id, utc_now


RISK_SCHEMA_VERSION = "1.0"
SEMVER_PATTERN = re.compile(r"^\d+\.\d+\.\d+$")
RISK_COMPONENT_KEYS = {
    "exposure",
    "likelihood",
    "impact",
    "asset_value",
    "detection_gap",
    "confidence",
    "assumption_penalty",
}


class OperationalImpact(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    UNKNOWN = "UNKNOWN"


class RemediationActionType(str, Enum):
    RESTRICT_NETWORK_INGRESS = "RESTRICT_NETWORK_INGRESS"
    REMOVE_PUBLIC_RESOURCE_ACCESS = "REMOVE_PUBLIC_RESOURCE_ACCESS"
    REMOVE_IAM_CAPABILITY = "REMOVE_IAM_CAPABILITY"
    DETACH_WORKLOAD_IDENTITY = "DETACH_WORKLOAD_IDENTITY"
    ENABLE_S3_PUBLIC_ACCESS_BLOCK = "ENABLE_S3_PUBLIC_ACCESS_BLOCK"
    REQUIRE_IMDSV2 = "REQUIRE_IMDSV2"
    ENABLE_DETECTION_CONTROL = "ENABLE_DETECTION_CONTROL"
    MANUAL_REVIEW = "MANUAL_REVIEW"


def _enum(enum_type, value, field_name):
    try:
        return value if isinstance(value, enum_type) else enum_type(str(value).upper())
    except ValueError as exc:
        raise SchemaValidationError(
            enum_type.__name__,
            [f"{field_name} must be one of: {', '.join(item.value for item in enum_type)}"],
        ) from exc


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


def _strings(errors, field_name, value, *, allow_empty=False, ordered=False):
    if not isinstance(value, list) or not all(
        isinstance(item, str) and item.strip() for item in value
    ):
        errors.append(f"{field_name} must be a list of non-empty strings")
        return []
    if len(value) != len(set(value)):
        errors.append(f"{field_name} must not contain duplicates")
    normalized = list(value) if ordered else sorted(set(value))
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


def severity_for_score(score: int) -> Severity:
    if score >= 80:
        return Severity.CRITICAL
    if score >= 60:
        return Severity.HIGH
    if score >= 40:
        return Severity.MEDIUM
    if score >= 20:
        return Severity.LOW
    return Severity.INFO


@dataclass
class RiskAssessment:
    path_id: str
    scoring_model_version: str
    score: int
    severity: Severity | str
    components: dict[str, int]
    rationale: list[str]
    contributing_finding_ids: list[str] = field(default_factory=list)
    assumptions: list[str] = field(default_factory=list)
    id: str | None = None
    schema_version: str = RISK_SCHEMA_VERSION
    assessed_at: str = field(default_factory=utc_now)

    def __post_init__(self):
        self.severity = _enum(Severity, self.severity, "severity")
        errors = []
        if self.schema_version != RISK_SCHEMA_VERSION:
            errors.append(f"schema_version must be '{RISK_SCHEMA_VERSION}'")
        _timestamp(errors, "assessed_at", self.assessed_at)
        _text(errors, "path_id", self.path_id)
        if not isinstance(self.scoring_model_version, str) or not SEMVER_PATTERN.fullmatch(
            self.scoring_model_version
        ):
            errors.append("scoring_model_version must use semantic version N.N.N")
        if not isinstance(self.score, int) or isinstance(self.score, bool) or not 0 <= self.score <= 100:
            errors.append("score must be an integer from 0 to 100")
        if isinstance(self.score, int) and not isinstance(self.score, bool):
            expected_severity = severity_for_score(self.score)
            if self.severity != expected_severity:
                errors.append(
                    f"severity must be {expected_severity.value} for score {self.score}"
                )
        if not isinstance(self.components, dict):
            errors.append("components must be an object")
            canonical_components = "{}"
        else:
            missing = sorted(RISK_COMPONENT_KEYS - self.components.keys())
            unknown = sorted(self.components.keys() - RISK_COMPONENT_KEYS)
            if missing:
                errors.append("components missing keys: " + ", ".join(missing))
            if unknown:
                errors.append("components unknown keys: " + ", ".join(unknown))
            if not all(
                isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 100
                for value in self.components.values()
            ):
                errors.append("component values must be integers from 0 to 100")
            canonical_components = json.dumps(
                self.components, sort_keys=True, separators=(",", ":")
            )
        self.rationale = _strings(
            errors, "rationale", self.rationale, ordered=True
        )
        self.contributing_finding_ids = _strings(
            errors,
            "contributing_finding_ids",
            self.contributing_finding_ids,
            allow_empty=True,
        )
        self.assumptions = _strings(
            errors, "assumptions", self.assumptions, allow_empty=True
        )
        expected_id = stable_id(
            "risk-assessment", self.path_id, self.scoring_model_version
        )
        if self.id is None:
            self.id = expected_id
        elif self.id != expected_id:
            errors.append(f"id does not match stable risk identity; expected '{expected_id}'")
        if errors:
            raise SchemaValidationError("RiskAssessment", errors)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "path_id": self.path_id,
            "scoring_model_version": self.scoring_model_version,
            "score": self.score,
            "severity": self.severity.value,
            "components": dict(self.components),
            "rationale": list(self.rationale),
            "contributing_finding_ids": list(self.contributing_finding_ids),
            "assumptions": list(self.assumptions),
            "assessed_at": self.assessed_at,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "RiskAssessment":
        _check_keys("RiskAssessment", payload, set(cls.__dataclass_fields__))
        return cls(**payload)


@dataclass
class RemediationProposal:
    proposal_version: str
    action_type: RemediationActionType | str
    title: str
    description: str
    path_ids: list[str]
    target_edge_ids: list[str]
    target_finding_ids: list[str]
    breaks_path: bool
    improves_detection: bool
    operational_impact: OperationalImpact | str
    priority: int
    verification_steps: list[str]
    assumptions: list[str] = field(default_factory=list)
    id: str | None = None
    schema_version: str = RISK_SCHEMA_VERSION
    created_at: str = field(default_factory=utc_now)

    def __post_init__(self):
        self.action_type = _enum(RemediationActionType, self.action_type, "action_type")
        self.operational_impact = _enum(
            OperationalImpact, self.operational_impact, "operational_impact"
        )
        errors = []
        if self.schema_version != RISK_SCHEMA_VERSION:
            errors.append(f"schema_version must be '{RISK_SCHEMA_VERSION}'")
        _timestamp(errors, "created_at", self.created_at)
        if not isinstance(self.proposal_version, str) or not SEMVER_PATTERN.fullmatch(
            self.proposal_version
        ):
            errors.append("proposal_version must use semantic version N.N.N")
        _text(errors, "title", self.title)
        _text(errors, "description", self.description)
        self.path_ids = _strings(errors, "path_ids", self.path_ids)
        self.target_edge_ids = _strings(
            errors, "target_edge_ids", self.target_edge_ids, allow_empty=True
        )
        self.target_finding_ids = _strings(
            errors, "target_finding_ids", self.target_finding_ids, allow_empty=True
        )
        if not self.target_edge_ids and not self.target_finding_ids:
            errors.append("at least one target edge or finding is required")
        if not isinstance(self.breaks_path, bool):
            errors.append("breaks_path must be boolean")
        if not isinstance(self.improves_detection, bool):
            errors.append("improves_detection must be boolean")
        if self.action_type == RemediationActionType.ENABLE_DETECTION_CONTROL:
            if self.breaks_path is not False:
                errors.append("ENABLE_DETECTION_CONTROL cannot claim breaks_path=true")
            if self.improves_detection is not True:
                errors.append("ENABLE_DETECTION_CONTROL requires improves_detection=true")
        if not isinstance(self.priority, int) or isinstance(self.priority, bool) or self.priority < 1:
            errors.append("priority must be a positive integer")
        self.verification_steps = _strings(
            errors, "verification_steps", self.verification_steps, ordered=True
        )
        self.assumptions = _strings(
            errors, "assumptions", self.assumptions, allow_empty=True
        )
        expected_id = stable_id(
            "remediation-proposal",
            self.proposal_version,
            self.action_type.value,
            self.target_edge_ids,
            self.target_finding_ids,
        )
        if self.id is None:
            self.id = expected_id
        elif self.id != expected_id:
            errors.append(
                f"id does not match stable remediation identity; expected '{expected_id}'"
            )
        if errors:
            raise SchemaValidationError("RemediationProposal", errors)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "proposal_version": self.proposal_version,
            "action_type": self.action_type.value,
            "title": self.title,
            "description": self.description,
            "path_ids": list(self.path_ids),
            "target_edge_ids": list(self.target_edge_ids),
            "target_finding_ids": list(self.target_finding_ids),
            "breaks_path": self.breaks_path,
            "improves_detection": self.improves_detection,
            "operational_impact": self.operational_impact.value,
            "priority": self.priority,
            "verification_steps": list(self.verification_steps),
            "assumptions": list(self.assumptions),
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "RemediationProposal":
        _check_keys("RemediationProposal", payload, set(cls.__dataclass_fields__))
        return cls(**payload)


__all__ = [
    "OperationalImpact",
    "RISK_COMPONENT_KEYS",
    "RISK_SCHEMA_VERSION",
    "RemediationActionType",
    "RemediationProposal",
    "RiskAssessment",
    "severity_for_score",
]
