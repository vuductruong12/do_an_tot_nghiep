from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.diff_schema import Comparison, GraphDiff, PathDiff, SnapshotDiff
from core.risk_schema import RemediationProposal, RiskAssessment
from core.simulation_schema import SimulationOperation, SimulationPatch
from tests.test_m07_schema import (
    comparison,
    graph_diff,
    path_diff,
    remediation,
    risk,
    snapshot_diff,
)


NOW = "2026-09-06T10:00:00Z"


def save_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def main() -> None:
    parser = argparse.ArgumentParser(description="Export deterministic M07.1 schema artifacts")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    assessment = risk()
    path_break = remediation()
    detection = remediation(
        action_type="ENABLE_DETECTION_CONTROL",
        title="Enable GuardDuty",
        description="Improve detection coverage without claiming to remove traversal.",
        target_edge_ids=[],
        target_finding_ids=["finding-guardduty"],
        breaks_path=False,
        improves_detection=True,
        operational_impact="LOW",
        priority=2,
    )
    operation_specs = [
        ("REMOVE_EDGE", [], ["graph-edge-1"]),
        ("RESTRICT_NETWORK_INGRESS", [], ["graph-edge-network"]),
        ("REMOVE_IAM_CAPABILITY", [], ["graph-edge-permission"]),
        ("ENABLE_S3_PUBLIC_ACCESS_BLOCK", ["graph-node-s3"], []),
        ("REQUIRE_IMDSV2", ["graph-node-ec2"], []),
        ("ENABLE_DETECTION_CONTROL", ["graph-node-guardduty"], []),
    ]
    operations = [
        SimulationOperation(
            operation_type=kind,
            target_node_ids=nodes,
            target_edge_ids=edges,
            parameters={"mode": "offline-only"},
        )
        for kind, nodes, edges in operation_specs
    ]
    patch = SimulationPatch(
        base_graph_id="graph-before",
        operations=operations,
        assumptions=["Simulation does not modify AWS."],
        requested_at=NOW,
    )
    snapshots = snapshot_diff()
    graphs = graph_diff()
    paths = path_diff()
    simulated = comparison()
    observed = comparison(
        comparison_type="OBSERVED_BEFORE_AFTER",
        snapshot_diff=snapshots,
        assumptions=["Both snapshots were observed independently."],
    )

    save_json(args.output / "scored_paths.json", {
        "schema_version": "1.0",
        "assessments": [assessment.to_dict()],
    })
    save_json(args.output / "remediation.json", {
        "schema_version": "1.0",
        "proposals": [path_break.to_dict(), detection.to_dict()],
    })
    save_json(args.output / "simulation.json", patch.to_dict())
    save_json(args.output / "snapshot_diff.json", snapshots.to_dict())
    save_json(args.output / "graph_diff.json", graphs.to_dict())
    save_json(args.output / "path_diff.json", paths.to_dict())
    save_json(args.output / "comparison.json", {
        "schema_version": "1.0",
        "comparisons": [simulated.to_dict(), observed.to_dict()],
    })
    save_json(args.output / "schema_summary.json", {
        "schema_version": "1.0",
        "tool_version": "0.7.1-m07.1",
        "risk_score_range": [0, 100],
        "severity_thresholds": {
            "INFO": [0, 19],
            "LOW": [20, 39],
            "MEDIUM": [40, 59],
            "HIGH": [60, 79],
            "CRITICAL": [80, 100],
        },
        "simulation_operation_allow_list": [item.operation_type.value for item in operations],
        "comparison_types": ["SIMULATED", "OBSERVED_BEFORE_AFTER"],
        "round_trip": {
            "risk": RiskAssessment.from_dict(assessment.to_dict()).to_dict() == assessment.to_dict(),
            "remediation": all(
                RemediationProposal.from_dict(item.to_dict()).to_dict() == item.to_dict()
                for item in (path_break, detection)
            ),
            "simulation": SimulationPatch.from_dict(patch.to_dict()).to_dict() == patch.to_dict(),
            "snapshot_diff": SnapshotDiff.from_dict(snapshots.to_dict()).to_dict() == snapshots.to_dict(),
            "graph_diff": GraphDiff.from_dict(graphs.to_dict()).to_dict() == graphs.to_dict(),
            "path_diff": PathDiff.from_dict(paths.to_dict()).to_dict() == paths.to_dict(),
            "comparison": all(
                Comparison.from_dict(item.to_dict()).to_dict() == item.to_dict()
                for item in (simulated, observed)
            ),
        },
        "real_aws_api_calls": 0,
    })


if __name__ == "__main__":
    main()
