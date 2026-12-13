from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.graph_pipeline import GraphPipeline
from core.graph_schema import GraphDocument
from core.pipeline import CollectionRulePipeline
from core.runtime import ScanContext
from scripts.export_m05_4_graph_merger_artifacts import (
    FIXTURES as CROSS_ACCOUNT_FIXTURES,
    build as build_cross_account,
    load_json,
    result_summary,
)
from tests.fixture_aws import FixtureSession


M03_FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "m03"
ACCOUNT = "123456789012"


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
        with (M03_FIXTURES / filename).open("r", encoding="utf-8") as handle:
            services.update(json.load(handle)["services"])
    return {"scenario": f"combined_{scenario}", "services": services}


def build_integrated_run():
    context = ScanContext.offline("ap-southeast-1")
    context.account_id = ACCOUNT
    context.session_id = "snapshot-m05-5-integrated"
    session = FixtureSession(combined_fixture("misconfigured"))
    run = CollectionRulePipeline(session, context).evaluate()
    return run, session


def main() -> None:
    parser = argparse.ArgumentParser(description="Export final M05 integration artifacts")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    output = args.output

    run, session = build_integrated_run()
    calls_after_pipeline = list(session.call_log)
    source = output / "offline_input"
    save_json(source / "resources.json", run.snapshot.resources_as_dicts())
    save_json(source / "relationships.json", run.snapshot.relationships_as_dicts())
    save_json(source / "findings.json", run.findings)
    offline = GraphPipeline().build_from_directory(source)
    if session.call_log != calls_after_pipeline:
        raise RuntimeError("Offline graph build unexpectedly caused an API call")

    positive = load_json(CROSS_ACCOUNT_FIXTURES / "positive.json")
    negative = load_json(CROSS_ACCOUNT_FIXTURES / "negative.json")
    account_a, account_b, assume, s3 = build_cross_account(positive)
    from core.graph_merger import GraphMerger

    merger = GraphMerger()
    cross_account_graph = merger.merge([account_a, account_b], [assume, s3])
    negative_results = {}
    for name, override in negative["cases"].items():
        values = dict(positive)
        values.update({key: value for key, value in override.items() if key in values})
        case_a, case_b, case_assume, case_s3 = build_cross_account(values)
        documents = [] if not override.get("include_source_graph", True) else [case_a]
        documents.append(case_b)
        capabilities = [case_s3]
        if override.get("include_assume_capability", True):
            capabilities.append(case_assume)
        negative_results[name] = result_summary(
            GraphMerger().merge(documents, capabilities)
        )

    save_json(output / "graph.json", run.graph.to_dict())
    save_json(output / "cross_account_graph.json", cross_account_graph.to_dict())
    save_json(output / "capabilities.json", run.graph_result.capability_resolution.to_dict())
    save_json(output / "positive_fixture.json", positive)
    save_json(output / "negative_fixture.json", {
        "fixture": negative,
        "results": negative_results,
    })
    save_json(output / "pipeline_manifest.json", run.manifest())
    save_json(output / "offline_rebuild_graph.json", offline.graph.to_dict())

    edge_types = {edge.edge_type for edge in run.graph.edges}
    cross_edge_types = {edge.edge_type for edge in cross_account_graph.edges}
    summary = {
        **run.graph_result.summary(),
        "pipeline_status": run.status.value,
        "rule_evaluation_count": len(run.rule_result.evaluations),
        "fixture_api_call_count": len(session.call_log),
        "real_aws_api_calls": 0,
        "offline_rebuild": {
            "graph_id": offline.graph.graph_id,
            "same_graph_id": offline.graph.graph_id == run.graph.graph_id,
            "same_node_ids": [item.id for item in offline.graph.nodes]
            == [item.id for item in run.graph.nodes],
            "same_edge_ids": [item.id for item in offline.graph.edges]
            == [item.id for item in run.graph.edges],
            "round_trip_equal": GraphDocument.from_dict(offline.graph.to_dict()).to_dict()
            == offline.graph.to_dict(),
        },
        "safety_checks": {
            "detection_gap_non_traversal": all(
                not edge.traversal_allowed
                for edge in run.graph.edges
                if edge.edge_type == "HAS_DETECTION_GAP"
            ),
            "has_network_exposure_edge": "REACHABLE_FROM_INTERNET" in edge_types,
            "has_s3_permission_edge": "CAN_READ" in edge_types,
            "cross_account_requires_resolved_trust": {
                "RESOLVES_TO", "TRUSTS_PRINCIPAL", "CAN_ASSUME_CROSS_ACCOUNT"
            }.issubset(cross_edge_types),
            "negative_cases_block_unsafe_edges": all(
                not value["has_cross_account_assume"]
                for name, value in negative_results.items()
                if name != "wrong_bucket"
            ),
            "wrong_bucket_has_no_s3_read": not negative_results["wrong_bucket"]["has_s3_read"],
        },
        "cross_account": result_summary(cross_account_graph),
    }
    save_json(output / "graph_summary.json", summary)


if __name__ == "__main__":
    main()
