from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.graph_builder import GraphBuilder
from core.graph_merger import GraphMerger
from core.graph_schema import Capability, GraphDocument
from core.inventory import CollectorResult, InventorySnapshot
from core.runtime import ScanContext
from core.schemas import Relationship, Resource


FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "m05" / "cross_account"
NOW = "2026-09-06T05:00:00Z"


def load_json(path: Path):
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def save_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def resource(account, kind, resource_id, arn=None, *, properties=None, tags=None):
    return Resource(
        resource_type=kind,
        resource_id=resource_id,
        resource_arn=arn,
        account_id=account,
        region="ap-southeast-1",
        name=resource_id,
        properties=properties or {},
        tags=tags or {},
        observed_at=NOW,
    )


def snapshot(account, snapshot_id, resources, relationships=()):
    context = ScanContext.offline()
    context.account_id = account
    context.session_id = snapshot_id
    return InventorySnapshot(context, [CollectorResult(
        collector="fixture",
        resources=list(resources),
        relationships=list(relationships),
        attempted_operations=1,
        successful_operations=1,
    )], observed_at=NOW)


def build(values):
    account_a = values["account_a"]
    account_b = values["account_b"]
    principal = resource(
        account_a, "IAMRole", values["principal_name"], values["principal_arn"]
    )
    role = resource(
        account_b,
        "IAMRole",
        values["target_role_name"],
        values["target_role_arn"],
        properties={"trust_policy": {"Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": values["trusted_principal_arn"]},
            "Action": values["trust_action"],
        }}},
    )
    external = resource(
        account_b,
        "ExternalPrincipal",
        f"AWS:{values['trusted_principal_arn']}",
        values["trusted_principal_arn"] if values["trusted_principal_arn"].startswith("arn:") else None,
        properties={"principal_type": "AWS"},
    )
    bucket = resource(
        account_b,
        "S3Bucket",
        values["bucket_name"],
        values["bucket_arn"],
        tags={"Sensitive": "true"},
    )
    trust = Relationship(
        source_id=role.id,
        target_id=external.id,
        relationship_type="TRUSTS",
        account_id=account_b,
        region="ap-southeast-1",
        evidence={"action": values["trust_action"], "condition": values.get("trust_condition", {})},
        observed_at=NOW,
    )
    assume = Capability(
        principal_id=principal.id,
        service="sts",
        actions=["sts:AssumeRole"],
        access=["ASSUME"],
        resource_patterns=[values["assume_resource"]],
        source_policy_ids=["policy-account-a-assume"],
        confidence="MEDIUM",
        assumptions=["identity policy scope is collected"],
        source_snapshot_ids=["snapshot-account-a"],
        observed_at=NOW,
    )
    s3 = Capability(
        principal_id=role.id,
        service="s3",
        actions=["s3:GetObject"],
        access=["READ"],
        resource_patterns=[values["s3_resource"]],
        source_policy_ids=["policy-account-b-s3"],
        confidence="MEDIUM",
        source_snapshot_ids=["snapshot-account-b"],
        observed_at=NOW,
    )
    graph_a = GraphBuilder().build(
        snapshot(account_a, "snapshot-account-a", [principal]), capabilities=[assume]
    )
    graph_b = GraphBuilder().build(
        snapshot(account_b, "snapshot-account-b", [role, external, bucket], [trust]),
        capabilities=[s3],
    )
    return graph_a, graph_b, assume, s3


def result_summary(graph: GraphDocument) -> dict:
    edge_types = sorted({item.edge_type for item in graph.edges})
    return {
        "graph_id": graph.graph_id,
        "account_ids": graph.account_ids,
        "node_count": len(graph.nodes),
        "edge_count": len(graph.edges),
        "edge_types": edge_types,
        "has_cross_account_assume": "CAN_ASSUME_CROSS_ACCOUNT" in edge_types,
        "has_s3_read": "CAN_READ" in edge_types,
        "has_external_resolution": "RESOLVES_TO" in edge_types,
        "external_placeholder_count": sum(item.node_type == "ExternalPrincipal" for item in graph.nodes),
        "round_trip_equal": GraphDocument.from_dict(graph.to_dict()).to_dict() == graph.to_dict(),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Export deterministic M05.4 merger artifacts")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    positive = load_json(FIXTURES / "positive.json")
    negative = load_json(FIXTURES / "negative.json")
    graph_a, graph_b, assume, s3 = build(positive)
    merger = GraphMerger()
    merged = merger.merge([graph_a, graph_b], [assume, s3])

    negative_results = {}
    for name, override in negative["cases"].items():
        values = dict(positive)
        values.update({key: value for key, value in override.items() if key in values})
        case_a, case_b, case_assume, case_s3 = build(values)
        documents = [] if not override.get("include_source_graph", True) else [case_a]
        documents.append(case_b)
        capabilities = [case_s3]
        if override.get("include_assume_capability", True):
            capabilities.append(case_assume)
        case_graph = GraphMerger().merge(documents, capabilities)
        negative_results[name] = result_summary(case_graph)

    save_json(args.output / "account_a_graph.json", graph_a.to_dict())
    save_json(args.output / "account_b_graph.json", graph_b.to_dict())
    save_json(args.output / "cross_account_graph.json", merged.to_dict())
    save_json(args.output / "capabilities.json", {
        "schema_version": "1.0",
        "capabilities": [item.to_dict() for item in sorted([assume, s3], key=lambda item: item.id)],
    })
    save_json(args.output / "positive_fixture.json", positive)
    save_json(args.output / "negative_fixture.json", {
        "fixture": negative,
        "results": negative_results,
    })
    save_json(args.output / "graph_summary.json", {
        **result_summary(merged),
        "real_aws_api_calls": 0,
        "networkx_node_count": merger.last_networkx_graph.number_of_nodes(),
        "networkx_edge_count": merger.last_networkx_graph.number_of_edges(),
        "summary": merged.summary,
        "positive_requirements": {
            "exact_principal_arn_resolved": "RESOLVES_TO" in {item.edge_type for item in merged.edges},
            "identity_permission_and_trust_matched": "CAN_ASSUME_CROSS_ACCOUNT" in {item.edge_type for item in merged.edges},
            "target_s3_capability_matched": "CAN_READ" in {item.edge_type for item in merged.edges},
            "two_accounts_preserved": set(merged.account_ids) == {positive["account_a"], positive["account_b"]},
        },
    })


if __name__ == "__main__":
    main()
