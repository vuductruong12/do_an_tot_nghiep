from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.graph_builder import GraphBuilder
from core.graph_schema import GraphDocument
from core.pipeline import CollectionRulePipeline
from core.runtime import ScanContext
from rules.engine import RuleEngine
from tests.fixture_aws import FixtureSession


FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "m03"
ACCOUNT = "123456789012"
OBSERVED_AT = "2026-09-06T04:00:00Z"


def save_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def combined_fixture(scenario: str) -> dict:
    services = {}
    for filename in (
        f"ec2_sg_{scenario}.json",
        f"iam_{scenario}.json",
        f"s3_{scenario}.json",
        f"detection_{scenario}.json",
    ):
        with (FIXTURES / filename).open("r", encoding="utf-8") as handle:
            services.update(json.load(handle)["services"])
    return {"scenario": f"combined_{scenario}", "services": services}


def build_scenario(scenario: str):
    context = ScanContext.offline()
    context.account_id = ACCOUNT
    context.session_id = f"snapshot-m05-3-{scenario}"
    session = FixtureSession(combined_fixture(scenario))
    pipeline = CollectionRulePipeline(session, context)
    snapshot = pipeline.collect()
    snapshot.observed_at = OBSERVED_AT
    for resource in snapshot.resources:
        resource.observed_at = OBSERVED_AT
    for relationship in snapshot.relationships:
        relationship.observed_at = OBSERVED_AT
    rule_result = RuleEngine().evaluate(snapshot)
    calls_after_rules = list(session.call_log)
    builder = GraphBuilder()
    document = builder.build(snapshot, rule_result.findings)
    if session.call_log != calls_after_rules:
        raise RuntimeError("GraphBuilder unexpectedly caused additional fixture API calls")
    restored = GraphDocument.from_dict(document.to_dict())
    resolution = builder.last_capability_resolution
    return {
        "document": document,
        "capabilities": resolution.to_dict() if resolution else None,
        "fixture_call_count": len(session.call_log),
        "finding_count": len(rule_result.findings),
        "round_trip_equal": restored.to_dict() == document.to_dict(),
        "networkx_node_count": builder.last_networkx_graph.number_of_nodes(),
        "networkx_edge_count": builder.last_networkx_graph.number_of_edges(),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Export reproducible M05.3 graph artifacts")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    normal = build_scenario("normal")
    misconfigured = build_scenario("misconfigured")
    graph = misconfigured["document"]
    traversal_edges = [item for item in graph.edges if item.traversal_allowed]
    annotation_traversal = [
        item.id for item in traversal_edges if item.edge_class.value == "ANNOTATION"
    ]

    save_json(args.output / "graph.json", graph.to_dict())
    save_json(args.output / "normal_graph.json", normal["document"].to_dict())
    save_json(args.output / "capabilities.json", misconfigured["capabilities"])
    save_json(args.output / "graph_summary.json", {
        "schema_version": graph.schema_version,
        "graph_id": graph.graph_id,
        "scenario": "misconfigured",
        "real_aws_api_calls": 0,
        "fixture_call_count": misconfigured["fixture_call_count"],
        "finding_count": misconfigured["finding_count"],
        "round_trip_equal": misconfigured["round_trip_equal"],
        "networkx_node_count": misconfigured["networkx_node_count"],
        "networkx_edge_count": misconfigured["networkx_edge_count"],
        "summary": graph.summary,
        "traversal_edge_types": sorted({item.edge_type for item in traversal_edges}),
        "annotation_traversal_edge_ids": annotation_traversal,
        "normal_graph": {
            "graph_id": normal["document"].graph_id,
            "finding_count": normal["finding_count"],
            "summary": normal["document"].summary,
            "round_trip_equal": normal["round_trip_equal"],
        },
    })
    save_json(args.output / "negative_checks.json", {
        "annotation_edges_are_non_traversal": not annotation_traversal,
        "sts_candidate_did_not_create_assume_edge": not any(
            item.edge_type in {"CAN_ASSUME", "CAN_ASSUME_CROSS_ACCOUNT"}
            for item in graph.edges
        ),
        "graph_has_no_dangling_edges": all(
            item.source_id in {node.id for node in graph.nodes}
            and item.target_id in {node.id for node in graph.nodes}
            for item in graph.edges
        ),
        "networkx_matches_document": (
            misconfigured["networkx_node_count"] == len(graph.nodes)
            and misconfigured["networkx_edge_count"] == len(graph.edges)
        ),
    })


if __name__ == "__main__":
    main()
