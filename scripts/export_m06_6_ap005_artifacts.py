from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.graph_merger import GraphMerger
from core.path_engine import PathEngine
from core.path_schema import AttackPathResult, load_path_templates
from tests.test_m05_graph_merger import build_case
from tests.test_m06_path_engine_ap005 import build_ap005_case


FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "m06"
CATALOG = PROJECT_ROOT / "rules" / "attack_path_rules.json"


def load_json(path: Path):
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def save_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def main() -> None:
    parser = argparse.ArgumentParser(description="Export M06.6 AP-005 artifacts")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    template = next(
        item for item in load_path_templates(CATALOG) if item.path_rule_id == "AP-005"
    )
    positive_fixture = load_json(FIXTURES / "ap005_positive.json")
    negative_fixture = load_json(FIXTURES / "ap005_negative.json")
    engine = PathEngine()
    graph, principal, target_role, bucket, assume, s3 = build_ap005_case(positive_fixture)
    paths = engine.find_paths(graph, template)
    node_index = {item.id: item for item in graph.nodes}
    edge_index = {item.id: item for item in graph.edges}

    negative_results = {}
    for name, override in negative_fixture["cases"].items():
        case_graph, _, _, _, _, _ = build_ap005_case(positive_fixture, override)
        case_paths = engine.find_paths(case_graph, template)
        negative_results[name] = {
            "graph_id": case_graph.graph_id,
            "path_count": len(case_paths),
            "expected_path_count": override["expected_path_count"],
            "edge_types": sorted({item.edge_type for item in case_graph.edges}),
            "passed": len(case_paths) == override["expected_path_count"],
        }

    condition = {"StringEquals": {"sts:ExternalId": "expected"}}
    conditional_graph, _, _, _, _, _ = build_ap005_case(
        positive_fixture, {"trust_condition": condition}
    )
    conditional_paths = engine.find_paths(conditional_graph, template)
    identity_condition = {"IpAddress": {"aws:SourceIp": "203.0.113.10/32"}}
    identity_condition_graph, _, _, _, _, _ = build_ap005_case(
        positive_fixture, {"assume_conditions": identity_condition}
    )
    identity_condition_paths = engine.find_paths(identity_condition_graph, template)
    user_override = {
        "principal_type": "IAMUser",
        "principal_name": "source-user",
        "principal_arn": "arn:aws:iam::111111111111:user/source-user",
        "trusted_principal_arn": "arn:aws:iam::111111111111:user/source-user",
    }
    user_graph, _, _, _, _, _ = build_ap005_case(positive_fixture, user_override)
    user_paths = engine.find_paths(user_graph, template)

    _, _, _, _, _, raw_assume, raw_s3, graph_a, graph_b = build_case(positive_fixture)
    merged_reverse = GraphMerger().merge([graph_b, graph_a], [raw_s3, raw_assume])

    save_json(args.output / "attack_paths.json", {
        "schema_version": "1.0",
        "path_count": len(paths),
        "paths": [item.to_dict() for item in paths],
    })
    save_json(args.output / "positive_fixture.json", positive_fixture)
    save_json(args.output / "negative_fixture.json", {
        "fixture": negative_fixture,
        "results": negative_results,
    })
    save_json(args.output / "cross_account_graph.json", graph.to_dict())
    save_json(args.output / "capabilities.json", {
        "schema_version": "1.0",
        "capabilities": [item.to_dict() for item in sorted([assume, s3], key=lambda item: item.id)],
    })
    save_json(args.output / "conditional_trust_path.json", {
        "condition": condition,
        "path_count": len(conditional_paths),
        "paths": [item.to_dict() for item in conditional_paths],
    })
    save_json(args.output / "conditional_identity_path.json", {
        "condition": identity_condition,
        "path_count": len(identity_condition_paths),
        "paths": [item.to_dict() for item in identity_condition_paths],
    })
    save_json(args.output / "iam_user_path.json", {
        "principal_type": "IAMUser",
        "path_count": len(user_paths),
        "paths": [item.to_dict() for item in user_paths],
    })
    save_json(args.output / "path_summary.json", {
        "schema_version": "1.0",
        "path_rule_id": template.path_rule_id,
        "path_rule_version": template.version,
        "template_id": template.id,
        "algorithm": "constrained_bfs",
        "positive_path_count": len(paths),
        "positive_statuses": sorted({item.status.value for item in paths}),
        "node_type_sequences": [
            [node_index[node_id].node_type for node_id in item.path_node_ids]
            for item in paths
        ],
        "edge_type_sequences": [
            [edge_index[edge_id].edge_type for edge_id in item.path_edge_ids]
            for item in paths
        ],
        "account_ids": sorted({account for item in paths for account in item.account_ids}),
        "all_paths_cross_account": all(item.cross_account for item in paths),
        "exact_principal_arn": principal.resource_arn,
        "target_role_arn": target_role.resource_arn,
        "target_bucket_arn": bucket.resource_arn,
        "exact_principal_match_preserved": all(
            item.evidence["steps"][0]["evidence"]["trust"]["principal_match"] == "EXACT_ARN"
            for item in paths
        ),
        "capability_provenance_preserved": all(
            assume.id in item.evidence["steps"][0]["capability_ids"]
            and s3.id in item.evidence["steps"][1]["capability_ids"]
            for item in paths
        ),
        "conditional_trust_statuses": sorted({item.status.value for item in conditional_paths}),
        "conditional_identity_statuses": sorted({
            item.status.value for item in identity_condition_paths
        }),
        "iam_user_source_supported": len(user_paths) == 1,
        "stable_round_trip": all(
            AttackPathResult.from_dict(item.to_dict()).to_dict() == item.to_dict()
            for item in paths
        ),
        "order_independent_graph": graph.graph_id == merged_reverse.graph_id,
        "negative_results": negative_results,
        "all_negative_cases_passed": all(item["passed"] for item in negative_results.values()),
        "real_aws_api_calls": 0,
    })


if __name__ == "__main__":
    main()
