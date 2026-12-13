from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from core.inventory import InventorySnapshot
from core.runtime import ScanIssue
from rules.base import BaseRule, RuleContext
from rules.detection import DETECTION_RULES
from rules.iam import IAM_RULES
from rules.network import NETWORK_RULES
from rules.s3 import S3_RULES


@dataclass
class RuleEvaluation:
    rule_id: str
    rule_version: str
    status: str
    finding_count: int
    reason: str | None = None

    def to_dict(self):
        return {
            "rule_id": self.rule_id,
            "rule_version": self.rule_version,
            "status": self.status,
            "finding_count": self.finding_count,
            "reason": self.reason,
        }


@dataclass
class RuleEngineResult:
    findings: list[dict[str, Any]] = field(default_factory=list)
    evaluations: list[RuleEvaluation] = field(default_factory=list)
    issues: list[ScanIssue] = field(default_factory=list)

    def findings_as_dicts(self):
        return list(self.findings)

    def evaluations_as_dicts(self):
        return [item.to_dict() for item in self.evaluations]

    def issues_as_dicts(self):
        return [item.to_dict() for item in self.issues]


class RuleEngine:
    def __init__(self, rules: tuple[BaseRule, ...] | None = None):
        default_rules = (*NETWORK_RULES, *IAM_RULES, *S3_RULES, *DETECTION_RULES)
        self.rules = tuple(default_rules if rules is None else rules)

    def evaluate(self, snapshot: InventorySnapshot) -> RuleEngineResult:
        context = RuleContext(snapshot)
        result = RuleEngineResult()
        findings_by_id = {}
        for rule in self.rules:
            try:
                outcome = rule.evaluate(context)
                for finding in outcome.findings:
                    findings_by_id.setdefault(finding["id"], finding)
                result.evaluations.append(RuleEvaluation(
                    rule_id=rule.rule_id,
                    rule_version=rule.rule_version,
                    status=outcome.status,
                    finding_count=len({item["id"] for item in outcome.findings}),
                    reason=outcome.reason,
                ))
            except Exception as exc:
                result.evaluations.append(RuleEvaluation(
                    rule_id=rule.rule_id,
                    rule_version=rule.rule_version,
                    status="FAILED",
                    finding_count=0,
                    reason=str(exc) or exc.__class__.__name__,
                ))
                result.issues.append(ScanIssue(
                    level="ERROR",
                    stage="rule_evaluation",
                    plugin=rule.rule_id,
                    error_code=exc.__class__.__name__,
                    message=str(exc) or exc.__class__.__name__,
                ))
        result.findings = list(findings_by_id.values())
        return result
