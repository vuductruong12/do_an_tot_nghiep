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
from tests.m06_graph_fixture import build_graph, load_json


FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "m06"
CATALOG = PROJECT_ROOT / "rules" / "attack_path_rules.json"


def save_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def main() -> None:
    parser = argparse.ArgumentParser(description="Export M06.2 AP-001 artifacts")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    template = next(
        item for item in load_path_templates(CATALOG) if item.path_rule_id == "AP-001"
    )
    positive_fixture = load_json(FIXTURES / "ap001_positive.json")
    negative_fixture = load_json(FIXTURES / "ap001_negative.json")
    engine = PathEngine()
    graph = build_graph(positive_fixture)
    paths = engine.find_paths(graph, template)

    negative_results = {}
    for name, payload in negative_fixture["cases"].items():
        case_graph = build_graph(payload)
        case_paths = engine.find_paths(case_graph, template)
        negative_results[name] = {
            "graph_id": case_graph.graph_id,
            "path_count": len(case_paths),
            "expected_path_count": payload["expected_path_count"],
            "passed": len(case_paths) == payload["expected_path_count"],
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
    save_json(args.output / "path_summary.json", {
        "schema_version": "1.0",
        "path_rule_id": template.path_rule_id,
        "path_rule_version": template.version,
        "template_id": template.id,
        "algorithm": "constrained_bfs",
        "queue_state_fields": [
            "current_node_id", "transition_index", "visited_node_ids",
            "path_edge_ids", "assumptions",
        ],
        "positive_path_count": len(paths),
        "positive_statuses": sorted({item.status.value for item in paths}),
        "stable_round_trip": all(
            AttackPathResult.from_dict(item.to_dict()).to_dict() == item.to_dict()
            for item in paths
        ),
        "negative_results": negative_results,
        "all_negative_cases_passed": all(
            item["passed"] for item in negative_results.values()
        ),
        "max_depth": template.max_depth,
        "max_paths": template.max_paths,
        "cycle_guard": True,
        "annotation_traversal": False,
        "real_aws_api_calls": 0,
    })


if __name__ == "__main__":
    main()
