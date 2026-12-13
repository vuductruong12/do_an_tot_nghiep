from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.path_engine import PathEngine
from core.path_pipeline import PathAnalysisPipeline
from core.pipeline import CollectionRulePipeline
from core.risk_score import (
    ASSUMPTION_PENALTY_WEIGHT,
    COMPONENT_WEIGHTS,
    RiskScoringEngine,
    SCORING_MODEL_VERSION,
)
from tests.fixture_aws import FixtureSession
from tests.test_m05_integration import combined_fixture, context
from tests.test_m06_integration import detection_finding
from tests.test_m06_path_engine_ap003 import build_ap003_case, ap003_template
from tests.test_m06_path_engine_ap004 import build_ap004_case, ap004_template
from tests.test_m06_path_engine_ap005 import build_ap005_case, ap005_template


M06_FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "m06"


def load_fixture(name: str):
    with (M06_FIXTURES / name).open("r", encoding="utf-8") as handle:
        return json.load(handle)


def save_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def scenario_assessment(engine, rule_id: str):
    if rule_id == "AP-003":
        graph, _ = build_ap003_case(load_fixture("ap003_positive.json"))
        path = PathEngine().find_paths(graph, ap003_template())[0]
        findings = []
    elif rule_id == "AP-004":
        graph, _, findings = build_ap004_case(load_fixture("ap004_positive.json"))
        path = PathEngine().find_paths(graph, ap004_template())[0]
    else:
        graph, *_ = build_ap005_case(load_fixture("ap005_positive.json"))
        path = PathEngine().find_paths(graph, ap005_template())[0]
        findings = []
    return {
        "path_rule_id": rule_id,
        "path": path.to_dict(),
        "risk": engine.score_path(graph, path, findings).to_dict(),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Export offline M07.2 risk artifacts")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    engine = RiskScoringEngine()
    session = FixtureSession(combined_fixture("misconfigured"))
    run = CollectionRulePipeline(session, context()).evaluate()
    calls_before_risk = len(session.call_log)
    scored = engine.score_paths(
        run.graph, run.path_result.paths, run.rule_result.findings
    )
    calls_after_risk = len(session.call_log)

    path_rule_by_id = {
        path.id: path.path_rule_id for path in run.path_result.paths
    }
    scenario_scores = [
        {
            "path_rule_id": path_rule_by_id[item.path_id],
            "path_id": item.path_id,
            "risk_id": item.id,
            "score": item.score,
            "severity": item.severity.value,
            "components": item.components,
        }
        for item in scored.assessments
    ]
    scenario_scores.extend(
        scenario_assessment(engine, rule_id) for rule_id in ("AP-003", "AP-004", "AP-005")
    )

    fixture = load_fixture("ap005_positive.json")
    conditional_graph, *_ = build_ap005_case(
        fixture,
        {"trust_condition": {"StringEquals": {"sts:ExternalId": "expected"}}},
    )
    conditional_path = PathEngine().find_paths(
        conditional_graph, ap005_template()
    )[0]
    conditional_risk = engine.score_path(conditional_graph, conditional_path)
    scenario_scores.append({
        "path_rule_id": "AP-005",
        "variant": "conditional_trust",
        "path": conditional_path.to_dict(),
        "risk": conditional_risk.to_dict(),
    })

    template = run.path_result.templates[0]
    raw_path = PathEngine().find_paths(run.graph, template)[0]
    account = raw_path.account_ids[0]
    cloudtrail_a = detection_finding(
        account, "ap-southeast-1", service="CloudTrail", rule_id="CT_DUP_A"
    )
    cloudtrail_b = detection_finding(
        account, "ap-southeast-1", service="CloudTrail", rule_id="CT_DUP_B"
    )
    one_path = PathAnalysisPipeline(templates=[template]).analyze(
        run.graph, [cloudtrail_a]
    ).paths[0]
    duplicate_path = PathAnalysisPipeline(templates=[template]).analyze(
        run.graph, [cloudtrail_a, cloudtrail_b]
    ).paths[0]
    one_risk = engine.score_path(run.graph, one_path, [cloudtrail_a])
    duplicate_risk = engine.score_path(
        run.graph, duplicate_path, [cloudtrail_a, cloudtrail_b]
    )

    save_json(args.output / "scored_paths.json", scored.to_dict())
    save_json(args.output / "risk_summary.json", scored.summary())
    save_json(args.output / "risk_model.json", {
        "schema_version": "1.0",
        "tool_version": "0.7.2-m07.2",
        "scoring_model_version": SCORING_MODEL_VERSION,
        "formula": (
            "round((exposure*20 + likelihood*20 + impact*25 + "
            "asset_value*20 + detection_gap*10 + confidence*5 - "
            "assumption_penalty*15) / 100), clamped to 0..100"
        ),
        "component_weights_percent": COMPONENT_WEIGHTS,
        "assumption_penalty_weight_percent": ASSUMPTION_PENALTY_WEIGHT,
        "detection_gap_cause_values": {"CLOUDTRAIL": 60, "GUARDDUTY": 40},
        "severity_thresholds": {
            "INFO": [0, 19],
            "LOW": [20, 39],
            "MEDIUM": [40, 59],
            "HIGH": [60, 79],
            "CRITICAL": [80, 100],
        },
    })
    save_json(args.output / "scenario_scores.json", {
        "schema_version": "1.0",
        "scenarios": scenario_scores,
    })
    save_json(args.output / "verification.json", {
        "schema_version": "1.0",
        "risk_stage_fixture_api_calls": calls_after_risk - calls_before_risk,
        "real_aws_api_calls": 0,
        "input_path_count": len(run.path_result.paths),
        "assessment_count": len(scored.assessments),
        "scores_descending": [item.score for item in scored.assessments]
        == sorted((item.score for item in scored.assessments), reverse=True),
        "path_identity_unchanged": raw_path.id == one_path.id == duplicate_path.id,
        "single_cloudtrail_detection_gap": one_risk.components["detection_gap"],
        "duplicate_cloudtrail_detection_gap": duplicate_risk.components["detection_gap"],
        "duplicate_cause_not_double_counted": (
            one_risk.components["detection_gap"]
            == duplicate_risk.components["detection_gap"]
            == 60
        ),
        "conditional_ap005_score": conditional_risk.score,
    })


if __name__ == "__main__":
    main()
