from __future__ import annotations

import warnings
from datetime import datetime, timezone
from typing import Any

from core.schemas import (
    SCHEMA_VERSION,
    Confidence,
    Finding,
    FindingCategory,
    Remediation,
    RemediationPriority,
    SchemaValidationError,
    Severity,
    utc_now,
)


SEVERITY_LEVELS = {item.value for item in Severity}
CATEGORY_LEVELS = {item.value for item in FindingCategory}


class LegacyFindingWarning(UserWarning):
    pass


def normalize_severity(severity):
    value = str(severity or "UNKNOWN").upper().strip()
    if value not in SEVERITY_LEVELS:
        raise SchemaValidationError(
            "Finding", ["severity must be one of: " + ", ".join(sorted(SEVERITY_LEVELS))]
        )
    return value


def normalize_category(category):
    value = str(category or "UNKNOWN").upper().strip()
    if value not in CATEGORY_LEVELS:
        raise SchemaValidationError(
            "Finding", ["category must be one of: " + ", ".join(sorted(CATEGORY_LEVELS))]
        )
    return value


def _remediation_from_text(rule_id: str, severity: str, text: str, references: list[str]) -> Remediation:
    priority = severity if severity in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"} else "INFO"
    return Remediation(
        title=f"Remediation for {rule_id}",
        description=text,
        priority=RemediationPriority(priority),
        actions=[text],
        references=references,
    )


def build_finding(
    *,
    rule_id,
    title,
    service,
    resource_type,
    resource_id=None,
    resource_arn=None,
    resource_name=None,
    account_id=None,
    region=None,
    severity="UNKNOWN",
    category="UNKNOWN",
    confidence="HIGH",
    tags=None,
    related_resources=None,
    assumptions=None,
    attack_effect=None,
    description="",
    evidence=None,
    remediation=None,
    references=None,
    compliance=None,
    rule_version="1.0.0",
    observed_at=None,
):
    """Build and validate a schema 1.0 finding."""
    normalized_severity = normalize_severity(severity)
    normalized_references = list(references or [])
    for compliance_item in compliance or []:
        value = f"compliance:{compliance_item}"
        if value not in normalized_references:
            normalized_references.append(value)

    remediation_model = None
    if isinstance(remediation, Remediation):
        remediation_model = remediation
    elif isinstance(remediation, dict):
        remediation_model = Remediation.from_dict(remediation)
    elif isinstance(remediation, str) and remediation.strip():
        remediation_model = _remediation_from_text(
            str(rule_id), normalized_severity, remediation.strip(), normalized_references
        )
    elif remediation is not None:
        raise SchemaValidationError("Finding", ["remediation must be null, string, object, or Remediation"])

    finding = Finding(
        rule_id=str(rule_id or ""),
        rule_version=str(rule_version or ""),
        title=str(title or ""),
        service=str(service or "").upper(),
        resource_type=str(resource_type or ""),
        resource_id=resource_id,
        resource_arn=resource_arn,
        resource_name=resource_name,
        account_id=account_id,
        region=region,
        severity=normalized_severity,
        category=normalize_category(category),
        confidence=str(confidence or "UNKNOWN").upper(),
        description=str(description or ""),
        evidence=dict(evidence or {}),
        related_resources=list(related_resources or []),
        assumptions=list(assumptions or []),
        remediation=remediation_model,
        references=normalized_references,
        tags=list(tags or []),
        attack_effect=attack_effect,
        observed_at=observed_at or utc_now(),
    )
    return finding.to_dict()


def _legacy_timestamp(value: Any, migration_messages: list[str]) -> str:
    if not value:
        migration_messages.append("legacy finding has no timestamp; observed_at uses migration time")
        return utc_now()
    text = str(value)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise SchemaValidationError("LegacyFinding", ["timestamp is not valid ISO 8601"]) from exc
    if parsed.tzinfo is None:
        migration_messages.append("legacy timestamp has no timezone; UTC was explicitly assumed")
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _emit_migration_messages(messages: list[str], warning_sink: list[str] | None) -> None:
    for message in messages:
        if warning_sink is not None:
            warning_sink.append(message)
        warnings.warn(message, LegacyFindingWarning, stacklevel=3)


def normalize_finding(
    raw_finding,
    default_service="",
    *,
    default_account_id=None,
    default_region=None,
    warning_sink: list[str] | None = None,
):
    """Validate schema 1.0 or explicitly migrate a legacy dictionary."""
    if not isinstance(raw_finding, dict):
        raise SchemaValidationError("Finding", ["finding must be a JSON object"])

    if raw_finding.get("schema_version") == SCHEMA_VERSION:
        return Finding.from_dict(raw_finding).to_dict()

    migration_messages = [
        "legacy finding without supported schema_version was migrated to schema 1.0"
    ]
    rule_id = raw_finding.get("rule_id")
    rule_version = raw_finding.get("rule_version")
    if not rule_version:
        rule_version = "legacy-unversioned"
        migration_messages.append("rule_version missing; marked as legacy-unversioned")

    account_id = raw_finding.get("account_id")
    if not account_id and default_account_id:
        account_id = default_account_id
        migration_messages.append("account_id enriched from ScanContext")
    region = raw_finding.get("region")
    if not region and default_region:
        region = default_region
        migration_messages.append("region enriched from ScanContext")

    references = list(raw_finding.get("references") or [])
    for compliance_item in raw_finding.get("compliance") or []:
        references.append(f"compliance:{compliance_item}")
        migration_messages.append("legacy compliance entry converted to a reference")

    remediation = raw_finding.get("remediation")
    remediation_model = None
    if isinstance(remediation, dict):
        remediation_model = Remediation.from_dict(remediation)
    elif isinstance(remediation, str) and remediation.strip():
        remediation_model = _remediation_from_text(
            str(rule_id or ""), normalize_severity(raw_finding.get("severity")), remediation, references
        )
        migration_messages.append("legacy remediation text converted to Remediation schema")
    elif remediation is not None:
        raise SchemaValidationError("LegacyFinding", ["remediation has an unsupported type"])

    resource_id = raw_finding.get("resource_id", raw_finding.get("resource"))
    result = Finding(
        rule_id=str(rule_id or ""),
        rule_version=str(rule_version),
        title=str(raw_finding.get("title") or raw_finding.get("description") or ""),
        service=str(raw_finding.get("service") or default_service or "").upper(),
        resource_type=str(raw_finding.get("resource_type") or ""),
        resource_id=resource_id,
        resource_arn=raw_finding.get("resource_arn"),
        resource_name=raw_finding.get("resource_name"),
        account_id=account_id,
        region=region,
        severity=normalize_severity(raw_finding.get("severity")),
        category=normalize_category(raw_finding.get("category")),
        confidence=str(raw_finding.get("confidence") or "UNKNOWN").upper(),
        description=str(raw_finding.get("description") or ""),
        evidence=dict(raw_finding.get("evidence") or {}),
        related_resources=list(raw_finding.get("related_resources") or []),
        assumptions=list(raw_finding.get("assumptions") or []),
        remediation=remediation_model,
        references=references,
        tags=list(raw_finding.get("tags") or []),
        attack_effect=raw_finding.get("attack_effect"),
        observed_at=_legacy_timestamp(
            raw_finding.get("observed_at", raw_finding.get("timestamp")), migration_messages
        ),
    ).to_dict()
    _emit_migration_messages(migration_messages, warning_sink)
    return result
