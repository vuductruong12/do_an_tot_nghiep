from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.graph_schema import Capability, GraphDocument, GraphEdge, GraphNode


OBSERVED_AT = "2026-09-06T02:35:33Z"
ACCOUNT_A = "111111111111"
ACCOUNT_B = "222222222222"
REGION = "ap-southeast-1"


def save_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def graph_node(account_id, node_type, resource_id, arn, snapshot_id, tags=None):
    return GraphNode(
        provider="AWS",
        partition="aws",
        node_type=node_type,
        resource_id=resource_id,
        resource_arn=arn,
        account_id=account_id,
        region=REGION,
        name=resource_id,
        properties={},
        tags=tags or {},
        source_snapshot_ids=[snapshot_id],
        observed_at=OBSERVED_AT,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Export deterministic M05.1 schema artifacts")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    output = args.output

    principal_a = graph_node(
        ACCOUNT_A,
        "IAMRole",
        "source-role",
        f"arn:aws:iam::{ACCOUNT_A}:role/source-role",
        "snapshot-a",
    )
    role_b = graph_node(
        ACCOUNT_B,
        "IAMRole",
        "target-role",
        f"arn:aws:iam::{ACCOUNT_B}:role/target-role",
        "snapshot-b",
    )
    bucket_b = graph_node(
        ACCOUNT_B,
        "S3Bucket",
        "sensitive-data",
        "arn:aws:s3:::sensitive-data",
        "snapshot-b",
        {"Sensitive": "true"},
    )
    internet = GraphNode(
        provider="AWS",
        partition="aws",
        node_type="Internet",
        resource_id="internet",
        resource_arn=None,
        account_id=None,
        region="global",
        source_snapshot_ids=["synthetic"],
        observed_at=OBSERVED_AT,
    )

    capability = Capability(
        principal_id=role_b.id,
        service="s3",
        actions=["s3:GetObject", "s3:PutObject"],
        access=["READ", "WRITE"],
        resource_patterns=["arn:aws:s3:::sensitive-data/*"],
        source_policy_ids=["policy-example-s3-access"],
        source_finding_ids=["finding-example-s3-access"],
        confidence="MEDIUM",
        assumptions=["SCP, RCP and deny precedence are not fully resolved"],
        conditions={},
        source_snapshot_ids=["snapshot-b"],
        observed_at=OBSERVED_AT,
    )
    assume_edge = GraphEdge(
        source_id=principal_a.id,
        target_id=role_b.id,
        edge_type="CAN_ASSUME_CROSS_ACCOUNT",
        edge_class="PERMISSION",
        source_account_id=ACCOUNT_A,
        target_account_id=ACCOUNT_B,
        cross_account=True,
        traversal_allowed=True,
        finding_ids=[],
        capability_ids=[],
        evidence={"identity_permission": True, "trust_policy_match": True},
        assumptions=["Effective permission evaluation is scoped to collected policies"],
        confidence="MEDIUM",
        source_snapshot_ids=["snapshot-a", "snapshot-b"],
        observed_at=OBSERVED_AT,
    )
    read_edge = GraphEdge(
        source_id=role_b.id,
        target_id=bucket_b.id,
        edge_type="CAN_READ",
        edge_class="PERMISSION",
        source_account_id=ACCOUNT_B,
        target_account_id=ACCOUNT_B,
        traversal_allowed=True,
        finding_ids=["finding-example-s3-access"],
        capability_ids=[capability.id],
        evidence={"resource_pattern": "arn:aws:s3:::sensitive-data/*"},
        assumptions=list(capability.assumptions),
        confidence="MEDIUM",
        source_snapshot_ids=["snapshot-b"],
        observed_at=OBSERVED_AT,
    )
    graph = GraphDocument(
        source_snapshot_ids=["snapshot-a", "snapshot-b"],
        account_ids=[ACCOUNT_A, ACCOUNT_B],
        regions=[REGION],
        nodes=[bucket_b, role_b, internet, principal_a],
        edges=[read_edge, assume_edge],
        coverage={
            ACCOUNT_A: {REGION: {"IAM": "COMPLETE"}},
            ACCOUNT_B: {REGION: {"IAM": "COMPLETE", "S3": "COMPLETE"}},
        },
        summary={"node_count": 4, "edge_count": 2, "cross_account_edge_count": 1},
        generated_at=OBSERVED_AT,
    )
    serialized = graph.to_dict()
    restored = GraphDocument.from_dict(json.loads(json.dumps(serialized, ensure_ascii=False)))

    save_json(output / "capability.json", capability.to_dict())
    save_json(output / "graph_schema_example.json", serialized)
    save_json(output / "round_trip_validation.json", {
        "schema_version": graph.schema_version,
        "graph_id": graph.graph_id,
        "restored_graph_id": restored.graph_id,
        "payload_equal": restored.to_dict() == serialized,
        "node_count": len(graph.nodes),
        "edge_count": len(graph.edges),
        "account_count": len(graph.account_ids),
    })


if __name__ == "__main__":
    main()
