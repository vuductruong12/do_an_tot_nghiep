from __future__ import annotations

import re
import uuid
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Iterable

from core.schemas import ScanIssue, utc_now


TOOL_VERSION = "0.8.0-m08"


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex}"


def sanitize_error_message(message: str) -> str:
    """Redact common AWS access-key shapes before persisting an error."""
    return re.sub(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", "[REDACTED_AWS_ACCESS_KEY]", str(message))


class ScanStatus(str, Enum):
    SUCCESS = "SUCCESS"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    NOT_RUN = "NOT_RUN"


@dataclass
class ScanContext:
    session_id: str
    started_at: str
    regions: list[str]
    credential_source: str
    account_id: str | None = None
    principal_arn: str | None = None
    principal_user_id: str | None = None
    mode: str = "live"
    tool_version: str = TOOL_VERSION

    @property
    def region(self) -> str:
        return self.regions[0] if self.regions else "ap-southeast-1"

    @classmethod
    def offline(cls, region: str = "ap-southeast-1") -> "ScanContext":
        return cls(
            session_id=new_id("session"),
            started_at=utc_now(),
            regions=[region],
            credential_source="offline-test",
            mode="offline",
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def issue_from_exception(
    exc: Exception,
    *,
    stage: str,
    plugin: str | None = None,
    service: str | None = None,
    operation: str | None = None,
) -> ScanIssue:
    response = getattr(exc, "response", None)
    error = response.get("Error", {}) if isinstance(response, dict) else {}
    error_code = error.get("Code") or exc.__class__.__name__
    message = error.get("Message") or str(exc) or exc.__class__.__name__
    retryable_codes = {
        "RequestTimeout",
        "RequestTimeoutException",
        "ServiceUnavailable",
        "Throttling",
        "ThrottlingException",
        "TooManyRequestsException",
    }
    return ScanIssue(
        level="ERROR",
        stage=stage,
        plugin=plugin,
        service=service,
        operation=operation,
        error_code=str(error_code),
        message=sanitize_error_message(message),
        retryable=str(error_code) in retryable_codes,
    )


@dataclass
class PluginOutput:
    findings: list[Any] = field(default_factory=list)
    issues: list[ScanIssue] = field(default_factory=list)


@dataclass
class PluginRunResult:
    plugin: str
    status: ScanStatus
    findings: list[dict[str, Any]] = field(default_factory=list)
    issues: list[ScanIssue] = field(default_factory=list)
    started_at: str | None = None
    completed_at: str | None = None
    duration_ms: int = 0

    def to_manifest_entry(self) -> dict[str, Any]:
        return {
            "plugin": self.plugin,
            "status": self.status.value,
            "finding_count": len(self.findings),
            "issue_count": len(self.issues),
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "duration_ms": self.duration_ms,
        }


@dataclass
class ScanRunResult:
    context: ScanContext
    requested_plugins: list[str]
    plugin_results: list[PluginRunResult]
    startup_issues: list[ScanIssue] = field(default_factory=list)
    run_id: str = field(default_factory=lambda: new_id("scan"))
    started_at: str = field(default_factory=utc_now)
    completed_at: str = field(default_factory=utc_now)

    @property
    def findings(self) -> list[dict[str, Any]]:
        return [finding for result in self.plugin_results for finding in result.findings]

    @property
    def issues(self) -> list[ScanIssue]:
        return self.startup_issues + [issue for result in self.plugin_results for issue in result.issues]

    @property
    def status(self) -> ScanStatus:
        requested = [result for result in self.plugin_results if result.plugin in self.requested_plugins]
        if not requested:
            return ScanStatus.FAILED

        statuses = [result.status for result in requested]
        if all(status in {ScanStatus.FAILED, ScanStatus.NOT_RUN} for status in statuses):
            return ScanStatus.FAILED
        if self.startup_issues or any(
            status in {ScanStatus.PARTIAL, ScanStatus.FAILED, ScanStatus.NOT_RUN}
            for status in statuses
        ):
            return ScanStatus.PARTIAL
        return ScanStatus.SUCCESS

    @property
    def coverage_complete(self) -> bool:
        return self.status == ScanStatus.SUCCESS

    def issues_as_dicts(self) -> list[dict[str, Any]]:
        return [issue.to_dict() for issue in self.issues]

    def manifest(self) -> dict[str, Any]:
        severity_counts: dict[str, int] = {}
        for finding in self.findings:
            severity = finding.get("severity", "UNKNOWN")
            severity_counts[severity] = severity_counts.get(severity, 0) + 1

        return {
            "run_id": self.run_id,
            "tool_version": self.context.tool_version,
            "status": self.status.value,
            "coverage_complete": self.coverage_complete,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "context": self.context.to_dict(),
            "requested_plugins": self.requested_plugins,
            "plugins": [result.to_manifest_entry() for result in self.plugin_results],
            "finding_count": len(self.findings),
            "issue_count": len(self.issues),
            "severity_counts": severity_counts,
        }


def normalize_issues(issues: Iterable[ScanIssue] | None) -> list[ScanIssue]:
    if issues is None:
        return []
    normalized = list(issues)
    if not all(isinstance(issue, ScanIssue) for issue in normalized):
        raise TypeError("Plugin issues must contain ScanIssue objects")
    return normalized
