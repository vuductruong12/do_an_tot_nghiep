from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from collectors.engine import InventoryCollectorEngine
from core.graph_pipeline import GraphBuildResult, GraphPipeline
from core.graph_schema import GraphDocument
from core.inventory import InventorySnapshot
from core.path_pipeline import PathAnalysisPipeline, PathAnalysisResult
from core.remediation_engine import RemediationEngine, RemediationResult
from core.risk_score import RiskScoringEngine, RiskScoringResult
from core.runtime import ScanContext, ScanIssue, ScanStatus, new_id
from core.schemas import utc_now
from core.what_if_engine import WhatIfEngine, WhatIfResult
from rules.base import BaseRule
from rules.engine import RuleEngine, RuleEngineResult


@dataclass
class AnalysisRunResult:
    context: ScanContext
    snapshot: InventorySnapshot
    rule_result: RuleEngineResult
    requested_rule_ids: list[str]
    graph_result: GraphBuildResult
    path_result: PathAnalysisResult
    risk_result: RiskScoringResult
    remediation_result: RemediationResult
    what_if_result: WhatIfResult | None = None
    startup_issues: list[ScanIssue] = field(default_factory=list)
    run_id: str = field(default_factory=lambda: new_id("scan"))
    started_at: str = field(default_factory=utc_now)
    completed_at: str = field(default_factory=utc_now)

    @property
    def findings(self) -> list[dict[str, Any]]:
        return self.rule_result.findings_as_dicts()

    @property
    def graph(self) -> GraphDocument:
        return self.graph_result.graph

    @property
    def capabilities(self) -> list[dict[str, Any]]:
        return [
            item.to_dict()
            for item in self.graph_result.capability_resolution.capabilities
        ]

    @property
    def attack_paths(self) -> list[dict[str, Any]]:
        return [item.to_dict() for item in self.path_result.paths]

    @property
    def risks(self) -> list[dict[str, Any]]:
        return [item.to_dict() for item in self.risk_result.assessments]

    @property
    def remediations(self) -> list[dict[str, Any]]:
        return [item.to_dict() for item in self.remediation_result.proposals]

    @property
    def issues(self) -> list[ScanIssue]:
        return [*self.startup_issues, *self.snapshot.issues, *self.rule_result.issues]

    @property
    def status(self) -> ScanStatus:
        if self.snapshot.status == ScanStatus.FAILED:
            return ScanStatus.FAILED
        if (
            self.startup_issues
            or self.snapshot.status == ScanStatus.PARTIAL
            or self.rule_result.issues
            or any(item.status == "FAILED" for item in self.rule_result.evaluations)
        ):
            return ScanStatus.PARTIAL
        return ScanStatus.SUCCESS

    @property
    def coverage_complete(self) -> bool:
        return self.status == ScanStatus.SUCCESS

    def issues_as_dicts(self) -> list[dict[str, Any]]:
        return [issue.to_dict() for issue in self.issues]

    @property
    def simulatable_remediations(self):
        """Return proposals that the What-if engine can translate safely."""
        return tuple(
            item
            for item in self.remediation_result.proposals
            if item.breaks_path or item.improves_detection
        )

    def simulate_what_if(
        self,
        proposal_id: str | None = None,
        *,
        selected_by_user: bool = False,
    ) -> WhatIfResult | None:
        """Simulate one remediation proposal on a graph clone.

        When no proposal ID is supplied, the highest-ranked path-breaking
        proposal is used to preserve the previous automatic-preview behavior.
        """
        if proposal_id is None:
            proposal = next(
                (item for item in self.simulatable_remediations if item.breaks_path),
                None,
            )
        else:
            proposal = next(
                (item for item in self.simulatable_remediations if item.id == proposal_id),
                None,
            )
            if proposal is None:
                raise ValueError(
                    f"Unknown or non-simulatable remediation proposal: {proposal_id}"
                )

        if proposal is None:
            self.what_if_result = None
            return None

        selection_note = (
            "User selected a remediation proposal for What-if simulation."
            if selected_by_user
            else "Automatically selected highest-ranked path-breaking proposal for preview."
        )
        what_if_engine = WhatIfEngine()
        patch = what_if_engine.patch_from_proposals(
            self.graph,
            [proposal],
            assumptions=[selection_note],
        )
        self.what_if_result = what_if_engine.simulate(
            self.graph, self.rule_result.findings, patch
        )
        return self.what_if_result

    def manifest(self) -> dict[str, Any]:
        severity_counts: dict[str, int] = {}
        for finding in self.findings:
            severity = finding.get("severity", "UNKNOWN")
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        return {
            "schema_version": "1.0",
            "run_id": self.run_id,
            "tool_version": self.context.tool_version,
            "status": self.status.value,
            "coverage_complete": self.coverage_complete,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "context": self.context.to_dict(),
            "requested_rule_ids": list(self.requested_rule_ids),
            "finding_count": len(self.findings),
            "issue_count": len(self.issues),
            "severity_counts": severity_counts,
            "inventory": self.snapshot.manifest(),
            "rule_evaluations": self.rule_result.evaluations_as_dicts(),
            "graph": self.graph_result.summary(),
            "attack_paths": self.path_result.summary(),
            "risk": self.risk_result.summary(),
            "remediation": self.remediation_result.summary(),
            "what_if": (
                self.what_if_result.summary()
                if self.what_if_result is not None
                else {
                    "schema_version": "1.0",
                    "result_type": "SIMULATED",
                    "status": "NOT_AVAILABLE",
                    "reason": "No translatable path-breaking remediation proposal.",
                }
            ),
        }


class CollectionRulePipeline:
    """Collect AWS state once, then evaluate one or more rule sets offline."""

    def __init__(
        self,
        session,
        context: ScanContext,
        *,
        startup_issues: list[ScanIssue] | None = None,
        collector_types=None,
    ):
        self.context = context
        self.startup_issues = list(startup_issues or [])
        kwargs = {} if collector_types is None else {"collector_types": collector_types}
        self.collector_engine = InventoryCollectorEngine(session, context, **kwargs)
        self.snapshot: InventorySnapshot | None = None

    def collect(self, *, refresh: bool = False) -> InventorySnapshot:
        if self.snapshot is None or refresh:
            self.snapshot = self.collector_engine.collect_all()
        return self.snapshot

    def evaluate(
        self,
        rules: tuple[BaseRule, ...] | None = None,
        *,
        auto_what_if: bool = True,
    ) -> AnalysisRunResult:
        started_at = utc_now()
        snapshot = self.collect()
        engine = RuleEngine(rules)
        result = engine.evaluate(snapshot)
        graph_result = GraphPipeline().build(snapshot, result.findings)
        path_result = PathAnalysisPipeline().analyze(graph_result.graph, result.findings)
        risk_result = RiskScoringEngine().score_paths(
            graph_result.graph, path_result.paths, result.findings
        )
        remediation_result = RemediationEngine().propose(
            graph_result.graph,
            path_result.paths,
            result.findings,
            risk_result.assessments,
        )
        analysis_run = AnalysisRunResult(
            context=self.context,
            snapshot=snapshot,
            rule_result=result,
            requested_rule_ids=[rule.rule_id for rule in engine.rules],
            graph_result=graph_result,
            path_result=path_result,
            risk_result=risk_result,
            remediation_result=remediation_result,
            startup_issues=self.startup_issues,
            started_at=started_at,
            completed_at=utc_now(),
        )
        if auto_what_if:
            analysis_run.simulate_what_if()
        return analysis_run
