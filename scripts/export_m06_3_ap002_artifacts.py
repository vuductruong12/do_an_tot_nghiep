from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.path_engine import PathEngine
from core.path_schema import AttackPathResult, load_path_templates
from tests.m06_graph_fixture import load_json
from tests.test_m06_path_engine_ap002 import build_s3_case


FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "m06"
CATALOG = PROJECT_ROOT / "rules" / "attack_path_rules.json"


def save_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def main() -> None:
    parser = argparse.ArgumentParser(description="Export M06.3 AP-002 artifacts")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    template = next(
        item for item in load_path_templates(CATALOG) if item.path_rule_id == "AP-002"
    )
    positive_fixture = load_json(FIXTURES / "ap002_positive.json")
    negative_fixture = load_json(FIXTURES / "ap002_negative.json")
    engine = PathEngine()

    positive_results = {}
    positive_graphs = {}
    all_paths = []
    for name, case in positive_fixture["cases"].items():
        _, rule_result, graph = build_s3_case(case)
        paths = engine.find_paths(graph, template)
        all_paths.extend(paths)
        positive_graphs[name] = graph.to_dict()
        positive_results[name] = {
            "graph_id": graph.graph_id,
            "finding_rule_ids": sorted(item["rule_id"] for item in rule_result.findings),
            "path_count": len(paths),
            "expected_path_count": case["expected_path_count"],
            "path_edge_types": sorted({
                edge.edge_type
                for edge in graph.edges
                if any(edge.id in path.path_edge_ids for path in paths)
            }),
            "passed": len(paths) == case["expected_path_count"],
        }

    negative_results = {}
    for name, case in negative_fixture["cases"].items():
        _, rule_result, graph = build_s3_case(case)
        paths = engine.find_paths(graph, template)
        negative_results[name] = {
            "graph_id": graph.graph_id,
            "finding_rule_ids": sorted(item["rule_id"] for item in rule_result.findings),
            "path_count": len(paths),
            "expected_path_count": case["expected_path_count"],
            "annotation_edge_count": sum(
                edge.edge_class.value == "ANNOTATION" for edge in graph.edges
            ),
            "passed": len(paths) == case["expected_path_count"],
        }

    all_paths = sorted({item.id: item for item in all_paths}.values(), key=lambda item: item.id)
    save_json(args.output / "attack_paths.json", {
        "schema_version": "1.0",
        "path_count": len(all_paths),
        "paths": [item.to_dict() for item in all_paths],
    })
    save_json(args.output / "positive_fixture.json", {
        "fixture": positive_fixture,
        "results": positive_results,
    })
    save_json(args.output / "negative_fixture.json", {
        "fixture": negative_fixture,
        "results": negative_results,
    })
    save_json(args.output / "positive_graphs.json", positive_graphs)
    save_json(args.output / "path_summary.json", {
        "schema_version": "1.0",
        "path_rule_id": template.path_rule_id,
        "path_rule_version": template.version,
        "template_id": template.id,
        "algorithm": "constrained_bfs",
        "positive_case_count": len(positive_results),
        "positive_path_count": len(all_paths),
        "positive_edge_types": sorted({
            edge_type
            for result in positive_results.values()
            for edge_type in result["path_edge_types"]
        }),
        "positive_results": positive_results,
        "negative_results": negative_results,
        "all_positive_cases_passed": all(item["passed"] for item in positive_results.values()),
        "all_negative_cases_passed": all(item["passed"] for item in negative_results.values()),
        "stable_round_trip": all(
            AttackPathResult.from_dict(item.to_dict()).to_dict() == item.to_dict()
            for item in all_paths
        ),
        "effective_access_controls": [
            "account_public_access_block",
            "bucket_public_access_block",
            "bucket_policy",
            "bucket_acl",
            "object_ownership",
        ],
        "annotation_traversal": False,
        "real_aws_api_calls": 0,
    })


if __name__ == "__main__":
    main()
