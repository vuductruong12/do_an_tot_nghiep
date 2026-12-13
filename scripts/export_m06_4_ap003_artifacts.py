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
from tests.test_m06_path_engine_ap003 import build_ap003_case


FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "m06"
CATALOG = PROJECT_ROOT / "rules" / "attack_path_rules.json"


def save_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def main() -> None:
    parser = argparse.ArgumentParser(description="Export M06.4 AP-003 artifacts")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    template = next(
        item for item in load_path_templates(CATALOG) if item.path_rule_id == "AP-003"
    )
    positive_fixture = load_json(FIXTURES / "ap003_positive.json")
    negative_fixture = load_json(FIXTURES / "ap003_negative.json")
    engine = PathEngine()
    graph, capability = build_ap003_case(positive_fixture)
    paths = engine.find_paths(graph, template)
    node_index = {item.id: item for item in graph.nodes}
    edge_index = {item.id: item for item in graph.edges}

    negative_results = {}
    for name, override in negative_fixture["cases"].items():
        case_graph, _ = build_ap003_case(positive_fixture, override)
        case_paths = engine.find_paths(case_graph, template)
        negative_results[name] = {
            "graph_id": case_graph.graph_id,
            "path_count": len(case_paths),
            "expected_path_count": override["expected_path_count"],
            "edge_types": sorted({item.edge_type for item in case_graph.edges}),
            "passed": len(case_paths) == override["expected_path_count"],
        }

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
    save_json(args.output / "positive_graph.json", graph.to_dict())
    save_json(args.output / "capability.json", capability.to_dict())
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
        "required_assumptions_present": all(
            set(template.required_assumptions).issubset(item.assumptions)
            for item in paths
        ),
        "capability_provenance_present": all(
            capability.id in item.evidence["steps"][-1]["capability_ids"]
            for item in paths
        ),
        "stable_round_trip": all(
            AttackPathResult.from_dict(item.to_dict()).to_dict() == item.to_dict()
            for item in paths
        ),
        "negative_results": negative_results,
        "all_negative_cases_passed": all(
            item["passed"] for item in negative_results.values()
        ),
        "real_aws_api_calls": 0,
    })


if __name__ == "__main__":
    main()
