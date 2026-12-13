from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.path_engine import PathEngine
from core.pipeline import CollectionRulePipeline
from core.remediation_engine import RemediationEngine
from core.risk_score import RiskScoringEngine
from core.schemas import Finding
from core.simulation_schema import SimulationOperation, SimulationPatch
from core.what_if_engine import WHAT_IF_MODEL_VERSION, WhatIfEngine
from tests.fixture_aws import FixtureSession
from tests.test_m05_integration import combined_fixture, context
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


def direct_patch(graph, kind, *, nodes=(), edges=()):
    return SimulationPatch(
        graph.graph_id,
        [SimulationOperation(kind, list(nodes), list(edges))],
        assumptions=["Offline verification fixture."],
    )


def compact(result):
    return {
        "patch": result.patch.to_dict(),
        "operation_effects": [item.to_dict() for item in result.operation_effects],
        "summary": result.summary(),
        "assumptions": list(result.assumptions),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Export offline M07.4 What-if artifacts")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    engine = WhatIfEngine()
    risk_engine = RiskScoringEngine()
    remediation_engine = RemediationEngine()
    session = FixtureSession(combined_fixture("misconfigured"))
    run = CollectionRulePipeline(session, context()).evaluate()
    graph_before = copy.deepcopy(run.graph.to_dict())
    findings_before = copy.deepcopy(run.findings)
    calls_before = len(session.call_log)

    risks = risk_engine.score_paths(
        run.graph, run.path_result.paths, run.rule_result.findings
    )
    remediation = remediation_engine.propose(
        run.graph,
        run.path_result.paths,
        run.rule_result.findings,
        risks.assessments,
    )
    public_proposal = next(
        item for item in remediation.proposals
        if item.action_type.value == "REMOVE_PUBLIC_RESOURCE_ACCESS"
    )
    proposal_patch = engine.patch_from_proposals(
        run.graph, [public_proposal], assumptions=["Selected priority remediation fixture."]
    )
    proposal_result = engine.simulate(
        run.graph, run.rule_result.findings, proposal_patch
    )

    path_by_rule = {item.path_rule_id: item for item in run.path_result.paths}
    ap001 = path_by_rule["AP-001"]
    ap002 = path_by_rule["AP-002"]
    restrict_result = engine.simulate(
        run.graph,
        run.rule_result.findings,
        direct_patch(
            run.graph,
            "RESTRICT_NETWORK_INGRESS",
            edges=[ap001.path_edge_ids[0]],
        ),
    )
    remove_edge_result = engine.simulate(
        run.graph,
        run.rule_result.findings,
        direct_patch(run.graph, "REMOVE_EDGE", edges=[ap002.path_edge_ids[0]]),
    )
    bucket = next(
        item for item in run.graph.nodes
        if item.node_type == "S3Bucket" and item.resource_id == "public-data"
    )
    bpa_result = engine.simulate(
        run.graph,
        run.rule_result.findings,
        direct_patch(
            run.graph, "ENABLE_S3_PUBLIC_ACCESS_BLOCK", nodes=[bucket.id]
        ),
    )

    typed_findings = [
        item if isinstance(item, Finding) else Finding.from_dict(item)
        for item in run.rule_result.findings
    ]
    detection_nodes = {}
    for service in ("CLOUDTRAIL", "GUARDDUTY"):
        finding = next(item for item in typed_findings if item.service.upper() == service)
        gap_edge = next(
            item for item in run.graph.edges
            if item.edge_type == "HAS_DETECTION_GAP" and finding.id in item.finding_ids
        )
        detection_nodes[service] = gap_edge.source_id
    detection_result = engine.simulate(
        run.graph,
        typed_findings,
        direct_patch(
            run.graph,
            "ENABLE_DETECTION_CONTROL",
            nodes=[detection_nodes["CLOUDTRAIL"]],
        ),
    )
    both_detection_patch = SimulationPatch(
        run.graph.graph_id,
        [
            SimulationOperation(
                "ENABLE_DETECTION_CONTROL", [detection_nodes["CLOUDTRAIL"]], []
            ),
            SimulationOperation(
                "ENABLE_DETECTION_CONTROL", [detection_nodes["GUARDDUTY"]], []
            ),
        ],
    )
    both_detection_result = engine.simulate(
        run.graph, typed_findings, both_detection_patch
    )

    ap004_graph, _, ap004_findings = build_ap004_case(
        load_fixture("ap004_positive.json")
    )
    ec2 = next(item for item in ap004_graph.nodes if item.node_type == "EC2Instance")
    imds_result = engine.simulate(
        ap004_graph,
        ap004_findings,
        direct_patch(ap004_graph, "REQUIRE_IMDSV2", nodes=[ec2.id]),
    )

    ap005_graph, *_ = build_ap005_case(load_fixture("ap005_positive.json"))
    ap005 = PathEngine().find_paths(ap005_graph, ap005_template())[0]
    iam_result = engine.simulate(
        ap005_graph,
        [],
        direct_patch(
            ap005_graph,
            "REMOVE_IAM_CAPABILITY",
            edges=[ap005.path_edge_ids[0]],
        ),
    )
    calls_after = len(session.call_log)

    scenarios = {
        "REMOVE_EDGE": compact(remove_edge_result),
        "RESTRICT_NETWORK_INGRESS": compact(restrict_result),
        "REMOVE_IAM_CAPABILITY": compact(iam_result),
        "ENABLE_S3_PUBLIC_ACCESS_BLOCK": compact(bpa_result),
        "REQUIRE_IMDSV2": compact(imds_result),
        "ENABLE_DETECTION_CONTROL": compact(detection_result),
        "ENABLE_BOTH_DETECTION_CONTROLS": compact(both_detection_result),
        "PATCH_FROM_REMEDIATION_PROPOSAL": compact(proposal_result),
    }
    save_json(args.output / "simulation.json", proposal_result.to_dict())
    save_json(args.output / "simulation_summary.json", proposal_result.summary())
    save_json(args.output / "simulated_graph.json", proposal_result.simulated_graph.to_dict())
    save_json(args.output / "simulated_findings.json", {
        "schema_version": "1.0",
        "result_type": "SIMULATED",
        "findings": [item.to_dict() for item in proposal_result.simulated_findings],
    })
    save_json(args.output / "remediation.json", remediation.to_dict())
    save_json(args.output / "scenario_simulations.json", {
        "schema_version": "1.0",
        "what_if_model_version": WHAT_IF_MODEL_VERSION,
        "scenarios": scenarios,
    })
    save_json(args.output / "operation_matrix.json", {
        "schema_version": "1.0",
        "what_if_model_version": WHAT_IF_MODEL_VERSION,
        "operations": {
            "REMOVE_EDGE": "Remove only selected graph edges.",
            "RESTRICT_NETWORK_INGRESS": "Remove selected public network edges and linked findings.",
            "REMOVE_IAM_CAPABILITY": "Remove selected IAM permission edges.",
            "ENABLE_S3_PUBLIC_ACCESS_BLOCK": "Set all four BPA controls and remove effective public S3 edges/findings.",
            "REQUIRE_IMDSV2": "Set HttpTokens=required and remove IMDSv1 condition edges/findings.",
            "ENABLE_DETECTION_CONTROL": "Remove targeted Detection Gap findings/annotations without removing traversal edges.",
        },
        "proposal_translation": {
            "REMOVE_PUBLIC_RESOURCE_ACCESS": "REMOVE_EDGE",
            "DETACH_WORKLOAD_IDENTITY": "REMOVE_EDGE",
            "RESTRICT_NETWORK_INGRESS": "RESTRICT_NETWORK_INGRESS",
            "REMOVE_IAM_CAPABILITY": "REMOVE_IAM_CAPABILITY",
            "REQUIRE_IMDSV2": "REQUIRE_IMDSV2",
            "ENABLE_DETECTION_CONTROL": "ENABLE_DETECTION_CONTROL",
            "MANUAL_REVIEW": "REJECTED",
        },
    })
    save_json(args.output / "verification.json", {
        "schema_version": "1.0",
        "result_type": "SIMULATED",
        "what_if_stage_fixture_api_calls": calls_after - calls_before,
        "real_aws_api_calls": 0,
        "all_six_operations_exercised": all(
            name in scenarios
            for name in (
                "REMOVE_EDGE",
                "RESTRICT_NETWORK_INGRESS",
                "REMOVE_IAM_CAPABILITY",
                "ENABLE_S3_PUBLIC_ACCESS_BLOCK",
                "REQUIRE_IMDSV2",
                "ENABLE_DETECTION_CONTROL",
            )
        ),
        "proposal_translation_cuts_ap002": ap002.id in proposal_result.summary()["removed_path_ids"],
        "restrict_network_cuts_ap001": ap001.id in restrict_result.summary()["removed_path_ids"],
        "iam_operation_cuts_ap005": ap005.id in iam_result.summary()["removed_path_ids"],
        "imdsv2_removes_only_ap004": (
            [item.path_rule_id for item in imds_result.simulated_paths.paths]
            == ["AP-001", "AP-003"]
        ),
        "detection_keeps_path_ids": (
            {item.id for item in detection_result.base_paths.paths}
            == {item.id for item in detection_result.simulated_paths.paths}
        ),
        "detection_reduces_aggregate_risk": (
            detection_result.aggregate_risk_after
            < detection_result.aggregate_risk_before
        ),
        "input_graph_unchanged": run.graph.to_dict() == graph_before,
        "input_findings_unchanged": run.findings == findings_before,
    })


if __name__ == "__main__":
    main()
