from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.diff_engine import DiffEngine
from core.path_pipeline import PathAnalysisPipeline
from core.pipeline import CollectionRulePipeline
from core.remediation_engine import RemediationEngine
from core.reporter import build_report_summary, save_html, save_json
from core.risk_score import RiskScoringEngine
from main import export_run
from rules.network import SecurityGroupOpenSSHWorldRule
from tests.fixture_aws import FixtureSession
from tests.test_m05_integration import combined_fixture, context
from tests.test_m06_path_engine_ap005 import build_ap005_case


AP005_FIXTURE = PROJECT_ROOT / "tests" / "fixtures" / "m06" / "ap005_positive.json"


def scan_run(scenario: str, session_id: str, rules=None):
    selected_context = context()
    selected_context.session_id = session_id
    return CollectionRulePipeline(
        FixtureSession(combined_fixture(scenario)), selected_context
    ).evaluate(rules=rules)


def export_observed_comparison(before, after, output: Path) -> dict:
    output.mkdir(parents=True, exist_ok=True)
    result = DiffEngine().compare_observed(
        base_snapshot=before.snapshot,
        target_snapshot=after.snapshot,
        base_findings=before.rule_result.findings,
        target_findings=after.rule_result.findings,
        base_graph=before.graph,
        target_graph=after.graph,
        base_paths=before.path_result,
        target_paths=after.path_result,
        base_risks=before.risk_result,
        target_risks=after.risk_result,
    )
    comparison = result.comparison.to_dict()
    summary = build_report_summary(
        after.findings,
        region="ap-southeast-1",
        scan_type="M08 observed after",
        scan_manifest=after.manifest(),
        scan_issues=after.issues_as_dicts(),
        attack_paths=after.attack_paths,
        risk_assessments=after.risks,
        remediation_proposals=after.remediations,
        what_if_summary=after.manifest()["what_if"],
        comparison=comparison,
        graph_summary=after.graph_result.summary(),
    )
    save_json(comparison, output / "comparison.json")
    save_json(result.snapshot_diff.to_dict(), output / "snapshot_diff.json")
    save_json(result.graph_diff.to_dict(), output / "graph_diff.json")
    save_json(result.path_diff.to_dict(), output / "path_diff.json")
    save_json(summary, output / "summary.json")
    save_html(
        after.findings,
        filename=output / "scan_report.html",
        region="ap-southeast-1",
        scan_type="M08 observed after",
        scan_manifest=after.manifest(),
        scan_issues=after.issues_as_dicts(),
        attack_paths=after.attack_paths,
        risk_assessments=after.risks,
        remediation_proposals=after.remediations,
        what_if_summary=after.manifest()["what_if"],
        comparison=comparison,
        graph_summary=after.graph_result.summary(),
        graph_document=after.graph,
        report_summary=summary,
    )
    return summary


def export_cross_account(output: Path) -> dict:
    output.mkdir(parents=True, exist_ok=True)
    fixture = json.loads(AP005_FIXTURE.read_text(encoding="utf-8"))
    graph, *_ = build_ap005_case(fixture)
    paths = PathAnalysisPipeline().analyze(graph, [])
    risks = RiskScoringEngine().score_paths(graph, paths.paths, [])
    remediation = RemediationEngine().propose(graph, paths.paths, [], risks.assessments)
    path_dicts = [item.to_dict() for item in paths.paths]
    risk_dicts = [item.to_dict() for item in risks.assessments]
    remediation_dicts = [item.to_dict() for item in remediation.proposals]
    graph_summary = {
        "graph_id": graph.graph_id,
        "summary": graph.summary,
        "account_ids": graph.account_ids,
        "regions": graph.regions,
    }
    manifest = {
        "run_id": "m08-cross-account-fixture",
        "status": "SUCCESS",
        "coverage_complete": True,
        "finding_count": 0,
        "requested_rule_ids": ["AP-005"],
        "context": {"regions": graph.regions},
        "inventory": {"collectors": []},
        "rule_evaluations": [],
        "attack_paths": paths.summary(),
    }
    summary = build_report_summary(
        [], region="us-east-1", scan_type="M08 AP-005 fixture",
        scan_manifest=manifest, attack_paths=path_dicts,
        risk_assessments=risk_dicts, remediation_proposals=remediation_dicts,
        graph_summary=graph_summary,
    )
    save_json(graph.to_dict(), output / "graph.json")
    save_json(paths.to_dict(), output / "attack_paths.json")
    save_json(risks.to_dict(), output / "scored_paths.json")
    save_json(remediation.to_dict(), output / "remediation.json")
    save_json(summary, output / "summary.json")
    save_html(
        [], filename=output / "scan_report.html", region="us-east-1",
        scan_type="M08 AP-005 fixture", scan_manifest=manifest,
        attack_paths=path_dicts, risk_assessments=risk_dicts,
        remediation_proposals=remediation_dicts, graph_summary=graph_summary,
        graph_document=graph,
        report_summary=summary,
    )
    return summary


def main():
    parser = argparse.ArgumentParser(description="Export deterministic M08 report fixtures.")
    parser.add_argument("--output-dir", required=True)
    args = parser.parse_args()
    root = Path(args.output_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)

    complete = scan_run("misconfigured", "m08-artifact-complete")
    partial = scan_run("access_denied", "m08-artifact-partial")
    zero = scan_run(
        "normal", "m08-artifact-zero", rules=(SecurityGroupOpenSSHWorldRule(),)
    )
    normal = scan_run("normal", "m08-artifact-observed-after")

    export_run(complete, "M08 complete", "ap-southeast-1", root / "complete_report")
    export_run(partial, "M08 partial", "ap-southeast-1", root / "partial_report")
    export_run(zero, "M08 zero finding", "ap-southeast-1", root / "zero_finding_report")
    observed = export_observed_comparison(complete, normal, root / "observed_comparison")
    cross_account = export_cross_account(root / "cross_account_report")

    artifact_summary = {
        "schema_version": "1.0",
        "source": "offline deterministic fixtures",
        "complete": json.loads((root / "complete_report" / "summary.json").read_text(encoding="utf-8")),
        "partial": json.loads((root / "partial_report" / "summary.json").read_text(encoding="utf-8")),
        "zero_finding": json.loads((root / "zero_finding_report" / "summary.json").read_text(encoding="utf-8")),
        "observed_comparison": observed,
        "cross_account": cross_account,
    }
    save_json(artifact_summary, root / "ARTIFACT_SUMMARY.json")
    print("M08 reporter artifacts exported successfully.")


if __name__ == "__main__":
    main()
