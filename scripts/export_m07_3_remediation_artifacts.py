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
from core.remediation_engine import PROPOSAL_VERSION, RemediationEngine
from core.risk_score import RiskScoringEngine
from tests.fixture_aws import FixtureSession
from tests.test_m05_integration import combined_fixture, context
from tests.test_m06_integration import detection_finding
from tests.test_m06_path_engine_ap003 import build_ap003_case, ap003_template
from tests.test_m06_path_engine_ap004 import build_ap004_case
from tests.test_m06_path_engine_ap005 import build_ap005_case, ap005_template


M06_FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "m06"


def load_fixture(name: str):
    with (M06_FIXTURES / name).open("r", encoding="utf-8") as handle:
        return json.load(handle)


def save_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def scenario(engine, risk_engine, graph, paths, findings=()):
    risks = risk_engine.score_paths(graph, paths, findings)
    remediation = engine.propose(graph, paths, findings, risks.assessments)
    return {
        "graph_id": graph.graph_id,
        "path_rule_ids": [item.path_rule_id for item in paths],
        "risks": risks.to_dict(),
        "remediation": remediation.to_dict(),
    }, remediation


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Export offline M07.3 remediation artifacts"
    )
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    engine = RemediationEngine()
    risk_engine = RiskScoringEngine()
    session = FixtureSession(combined_fixture("misconfigured"))
    run = CollectionRulePipeline(session, context()).evaluate()
    risks = risk_engine.score_paths(
        run.graph, run.path_result.paths, run.rule_result.findings
    )
    calls_before_remediation = len(session.call_log)
    remediation = engine.propose(
        run.graph,
        run.path_result.paths,
        run.rule_result.findings,
        risks.assessments,
    )
    calls_after_remediation = len(session.call_log)

    ap003_graph, _ = build_ap003_case(load_fixture("ap003_positive.json"))
    ap003_paths = PathEngine().find_paths(ap003_graph, ap003_template())
    ap003_scenario, ap003_remediation = scenario(
        engine, risk_engine, ap003_graph, ap003_paths
    )

    ap004_graph, _, ap004_findings = build_ap004_case(
        load_fixture("ap004_positive.json")
    )
    ap004_paths = PathAnalysisPipeline().analyze(
        ap004_graph, ap004_findings
    ).paths
    ap004_scenario, ap004_remediation = scenario(
        engine, risk_engine, ap004_graph, ap004_paths, ap004_findings
    )

    ap005_graph, *_ = build_ap005_case(load_fixture("ap005_positive.json"))
    ap005_paths = PathEngine().find_paths(ap005_graph, ap005_template())
    ap005_scenario, ap005_remediation = scenario(
        engine, risk_engine, ap005_graph, ap005_paths
    )

    template = run.path_result.templates[0]
    raw_path = PathEngine().find_paths(run.graph, template)[0]
    account = raw_path.account_ids[0]
    cloudtrail_a = detection_finding(
        account, "ap-southeast-1", service="CloudTrail", rule_id="CT_REMED_A"
    )
    cloudtrail_b = detection_finding(
        account, "us-east-1", service="CloudTrail", rule_id="CT_REMED_B"
    )
    duplicate_context = PathAnalysisPipeline(templates=[template]).analyze(
        run.graph, [cloudtrail_a, cloudtrail_b]
    )
    duplicate_remediation = engine.propose(
        run.graph,
        duplicate_context.paths,
        [cloudtrail_a, cloudtrail_b],
    )
    duplicate_detection = [
        item for item in duplicate_remediation.proposals if item.improves_detection
    ]

    all_scenarios = {
        "AP-003": ap003_scenario,
        "AP-004_shared_graph": ap004_scenario,
        "AP-005": ap005_scenario,
        "duplicate_cloudtrail": duplicate_remediation.to_dict(),
    }
    edge_mapping = {}
    for graph, result in (
        (run.graph, remediation),
        (ap003_graph, ap003_remediation),
        (ap004_graph, ap004_remediation),
        (ap005_graph, ap005_remediation),
    ):
        edges = {item.id: item for item in graph.edges}
        for proposal in result.proposals:
            for edge_id in proposal.target_edge_ids:
                edge_mapping.setdefault(edges[edge_id].edge_type, set()).add(
                    proposal.action_type.value
                )

    save_json(args.output / "scored_paths.json", risks.to_dict())
    save_json(args.output / "remediation.json", remediation.to_dict())
    save_json(args.output / "remediation_summary.json", remediation.summary())
    save_json(args.output / "scenario_remediation.json", {
        "schema_version": "1.0",
        "scenarios": all_scenarios,
    })
    save_json(args.output / "ranking_model.json", {
        "schema_version": "1.0",
        "tool_version": "0.7.3-m07.3",
        "proposal_version": PROPOSAL_VERSION,
        "ranking_order": [
            "estimated_paths_broken descending",
            "operational_impact LOW before MEDIUM before HIGH before UNKNOWN",
            "direct_entry_control first",
            "verification_ease ascending",
            "aggregate_risk_score descending",
            "action and target stable IDs for deterministic tie-break",
        ],
        "edge_type_to_action": {
            key: sorted(value) for key, value in sorted(edge_mapping.items())
        },
        "simulation_translation_for_m07_4": {
            "REMOVE_PUBLIC_RESOURCE_ACCESS": "REMOVE_EDGE",
            "DETACH_WORKLOAD_IDENTITY": "REMOVE_EDGE",
        },
    })
    save_json(args.output / "verification.json", {
        "schema_version": "1.0",
        "remediation_stage_fixture_api_calls": (
            calls_after_remediation - calls_before_remediation
        ),
        "real_aws_api_calls": 0,
        "main_proposal_count": len(remediation.proposals),
        "main_priorities_contiguous": [item.priority for item in remediation.proposals]
        == list(range(1, len(remediation.proposals) + 1)),
        "main_path_breaking_proposals": sum(
            1 for item in remediation.proposals if item.breaks_path
        ),
        "main_detection_proposals": sum(
            1 for item in remediation.proposals if item.improves_detection
        ),
        "detection_never_claims_path_break": all(
            not item.breaks_path
            for result in (
                remediation,
                ap003_remediation,
                ap004_remediation,
                ap005_remediation,
                duplicate_remediation,
            )
            for item in result.proposals
            if item.improves_detection
        ),
        "shared_edge_affected_path_count": len(ap004_remediation.proposals[0].path_ids),
        "shared_edge_ranked_first": (
            ap004_remediation.proposals[0].action_type.value
            == "RESTRICT_NETWORK_INGRESS"
        ),
        "duplicate_cloudtrail_proposal_count": len(duplicate_detection),
        "duplicate_cloudtrail_finding_count": (
            len(duplicate_detection[0].target_finding_ids)
            if duplicate_detection else 0
        ),
    })


if __name__ == "__main__":
    main()
