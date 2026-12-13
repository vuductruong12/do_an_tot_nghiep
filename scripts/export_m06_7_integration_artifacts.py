from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.path_pipeline import PathAnalysisPipeline
from core.pipeline import CollectionRulePipeline
from core.reporter import save_html
from rules.detection import DETECTION_RULES
from scripts.build_graph_offline import export_offline_graph
from tests.fixture_aws import FixtureSession
from tests.test_m05_integration import combined_fixture, context
from tests.test_m06_integration import detection_finding
from tests.test_m06_path_engine_ap005 import build_ap005_case


M06_FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "m06"


def load_json(path: Path):
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def save_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def main() -> None:
    parser = argparse.ArgumentParser(description="Export M06.7 integration artifacts")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    session = FixtureSession(combined_fixture("misconfigured"))
    run = CollectionRulePipeline(session, context()).evaluate()
    calls_after_run = list(session.call_log)
    repeated = PathAnalysisPipeline().analyze(run.graph, run.rule_result.findings)
    path_stage_additional_calls = len(session.call_log) - len(calls_after_run)

    full = args.output / "full_scan"
    save_json(full / "findings.json", run.findings)
    save_json(full / "graph.json", run.graph.to_dict())
    save_json(full / "attack_paths.json", run.path_result.to_dict())
    save_json(full / "path_summary.json", run.path_result.summary())
    save_json(full / "scan_manifest.json", run.manifest())
    save_html(
        run.findings,
        filename=full / "scan_report.html",
        region="ap-southeast-1",
        scan_type="Full scan fixture",
        scan_manifest=run.manifest(),
        scan_issues=run.issues_as_dicts(),
        attack_paths=run.attack_paths,
    )

    detection_session = FixtureSession(combined_fixture("misconfigured"))
    detection_run = CollectionRulePipeline(detection_session, context()).evaluate(DETECTION_RULES)
    detection_only = args.output / "detection_only"
    save_json(detection_only / "findings.json", detection_run.findings)
    save_json(detection_only / "attack_paths.json", detection_run.path_result.to_dict())
    save_json(detection_only / "path_summary.json", detection_run.path_result.summary())

    cross_fixture = load_json(M06_FIXTURES / "ap005_positive.json")
    cross_graph, _, _, _, _, _ = build_ap005_case(cross_fixture)
    cross_findings = [
        detection_finding(cross_fixture["account_a"], "ap-southeast-1", rule_id="GAP_A"),
        detection_finding(cross_fixture["account_b"], "ap-southeast-1", rule_id="GAP_B"),
        detection_finding("999999999999", "ap-southeast-1", rule_id="GAP_OUTSIDE_PATH"),
    ]
    cross_paths = PathAnalysisPipeline().analyze(cross_graph, cross_findings)
    cross = args.output / "cross_account"
    save_json(cross / "graph.json", cross_graph.to_dict())
    save_json(cross / "detection_findings.json", [item.to_dict() for item in cross_findings])
    save_json(cross / "attack_paths.json", cross_paths.to_dict())
    save_json(cross / "path_summary.json", cross_paths.summary())

    offline_input = args.output / "offline_input"
    save_json(offline_input / "resources.json", run.snapshot.resources_as_dicts())
    save_json(offline_input / "relationships.json", run.snapshot.relationships_as_dicts())
    save_json(offline_input / "findings.json", run.findings)
    offline_output = args.output / "offline_rebuild"
    offline_result = export_offline_graph(offline_input, offline_output)
    offline_paths = load_json(offline_output / "attack_paths.json")

    save_json(args.output / "integration_summary.json", {
        "schema_version": "1.0",
        "tool_version": run.context.tool_version,
        "official_template_count": len(run.path_result.templates),
        "official_rule_ids": [item.path_rule_id for item in run.path_result.templates],
        "full_scan": run.path_result.summary(),
        "full_scan_path_ids_stable_on_repeat": (
            [item.id for item in run.path_result.paths]
            == [item.id for item in repeated.paths]
        ),
        "detection_only": detection_run.path_result.summary(),
        "detection_only_has_no_orphan_context": (
            len(detection_run.path_result.paths) == 0
            and detection_run.path_result.summary()["detection_context_link_count"] == 0
        ),
        "cross_account": cross_paths.summary(),
        "cross_account_context_ids": (
            list(cross_paths.paths[0].detection_context) if cross_paths.paths else []
        ),
        "outside_account_context_excluded": all(
            cross_findings[2].id not in item.detection_context for item in cross_paths.paths
        ),
        "offline_graph_id": offline_result.graph.graph_id,
        "offline_path_count": offline_paths["path_count"],
        "offline_path_ids_match_live_fixture": (
            [item["id"] for item in offline_paths["paths"]]
            == [item.id for item in run.path_result.paths]
        ),
        "path_stage_additional_fixture_api_calls": path_stage_additional_calls,
        "real_aws_api_calls": 0,
    })


if __name__ == "__main__":
    main()
