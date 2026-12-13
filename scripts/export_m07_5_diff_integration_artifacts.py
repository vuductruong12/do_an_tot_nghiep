from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.diff_engine import DIFF_MODEL_VERSION, DiffEngine
from core.pipeline import CollectionRulePipeline
from core.reporter import save_html
from tests.fixture_aws import FixtureSession
from tests.test_m05_integration import combined_fixture, context


def save_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def build_run(scenario: str, snapshot_id: str):
    selected_context = context()
    selected_context.session_id = snapshot_id
    session = FixtureSession(combined_fixture(scenario))
    return session, CollectionRulePipeline(session, selected_context).evaluate()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    output = args.output

    before_session, before = build_run("misconfigured", "snapshot-m07-5-before")
    after_session, after = build_run("normal", "snapshot-m07-5-after")
    calls_after_collection = len(before_session.call_log) + len(after_session.call_log)

    engine = DiffEngine()
    simulated = engine.compare_simulated(before.graph, before.what_if_result)
    observed = engine.compare_observed(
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
        assumptions=["Before/after observations are controlled offline fixtures."],
    )

    save_json(output / "scored_paths.json", before.risk_result.to_dict())
    save_json(output / "risk_summary.json", before.risk_result.summary())
    save_json(output / "remediation.json", before.remediation_result.to_dict())
    save_json(output / "remediation_summary.json", before.remediation_result.summary())
    save_json(output / "simulation.json", before.what_if_result.to_dict())
    save_json(output / "snapshot_diff.json", observed.snapshot_diff.to_dict())
    save_json(output / "graph_diff.json", observed.graph_diff.to_dict())
    save_json(output / "path_diff.json", observed.path_diff.to_dict())
    save_json(output / "comparison.json", observed.comparison.to_dict())
    save_json(output / "comparison_summary.json", observed.summary())
    save_json(output / "simulated_graph_diff.json", simulated.graph_diff.to_dict())
    save_json(output / "simulated_path_diff.json", simulated.path_diff.to_dict())
    save_json(output / "simulated_comparison.json", simulated.comparison.to_dict())
    save_json(output / "simulated_comparison_summary.json", simulated.summary())
    save_html(
        before.findings,
        filename=output / "integrated_scan_report.html",
        region=before.context.region,
        scan_type="M07.5 offline fixture",
        scan_manifest=before.manifest(),
        scan_issues=before.issues_as_dicts(),
        attack_paths=before.attack_paths,
        risk_assessments=before.risks,
        remediation_proposals=before.remediations,
        what_if_summary=before.what_if_result.summary(),
        comparison=simulated.comparison.to_dict(),
    )
    save_json(output / "integration_manifest.json", {
        "schema_version": "1.0",
        "diff_model_version": DIFF_MODEL_VERSION,
        "main_pipeline_outputs": [
            "scored_paths.json",
            "risk_summary.json",
            "remediation.json",
            "remediation_summary.json",
            "simulation.json",
            "graph_diff.json",
            "path_diff.json",
            "comparison.json",
            "comparison_summary.json",
            "scan_report.html",
        ],
        "offline_before_after_outputs": [
            "snapshot_diff.json",
            "graph_diff.json",
            "path_diff.json",
            "comparison.json",
            "comparison_summary.json",
        ],
        "automatic_simulation_policy": (
            "Highest-ranked path-breaking remediation proposal; no AWS apply."
        ),
    })
    save_json(output / "verification.json", {
        "schema_version": "1.0",
        "diff_model_version": DIFF_MODEL_VERSION,
        "simulated_label": simulated.comparison.comparison_type.value,
        "observed_label": observed.comparison.comparison_type.value,
        "simulated_has_snapshot_diff": simulated.snapshot_diff is not None,
        "observed_has_snapshot_diff": observed.snapshot_diff is not None,
        "simulated_removed_path_count": len(simulated.path_diff.paths.removed_ids),
        "observed_removed_path_count": len(observed.path_diff.paths.removed_ids),
        "observed_removed_finding_count": len(observed.snapshot_diff.findings.removed_ids),
        "observed_risk_delta": observed.comparison.risk_delta,
        "diff_stage_additional_fixture_api_calls": (
            len(before_session.call_log) + len(after_session.call_log) - calls_after_collection
        ),
        "real_aws_api_calls": 0,
    })


if __name__ == "__main__":
    main()
