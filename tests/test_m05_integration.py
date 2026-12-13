import inspect
import json
import os
import tempfile
import unittest
from pathlib import Path

from core.graph_pipeline import GraphPipeline
from core.graph_schema import GraphDocument
from core.pipeline import CollectionRulePipeline
from core.runtime import ScanContext
from core.schemas import Resource, SchemaValidationError
from main import export_run
from scripts.build_graph_offline import export_offline_graph
from tests.fixture_aws import FixtureSession


PROJECT_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "m03"
ACCOUNT = "123456789012"


def combined_fixture(scenario):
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


def context():
    value = ScanContext.offline("ap-southeast-1")
    value.account_id = ACCOUNT
    value.session_id = "snapshot-m05-5-integration"
    return value


def write_json(path, payload):
    with Path(path).open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def export_source_json(run, folder):
    write_json(folder / "resources.json", run.snapshot.resources_as_dicts())
    write_json(folder / "relationships.json", run.snapshot.relationships_as_dicts())
    write_json(folder / "findings.json", run.findings)


class M05IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.session = FixtureSession(combined_fixture("misconfigured"))
        self.run = CollectionRulePipeline(self.session, context()).evaluate()

    def test_pipeline_returns_graph_and_capabilities_after_rules(self):
        self.assertEqual(self.run.graph, self.run.graph_result.graph)
        self.assertGreater(len(self.run.graph.nodes), 0)
        self.assertGreater(len(self.run.graph.edges), 0)
        self.assertEqual(
            len(self.run.capabilities),
            len(self.run.graph_result.capability_resolution.capabilities),
        )
        self.assertEqual(self.run.manifest()["graph"]["graph_id"], self.run.graph.graph_id)

    def test_graph_stage_does_not_make_additional_fixture_api_calls(self):
        first_calls = list(self.session.call_log)
        GraphPipeline().build(self.run.snapshot, self.run.findings)
        self.assertEqual(self.session.call_log, first_calls)

    def test_offline_json_rebuild_has_same_graph_identity(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp)
            export_source_json(self.run, source)
            offline = GraphPipeline().build_from_directory(source)
            self.assertEqual(offline.graph.graph_id, self.run.graph.graph_id)
            self.assertEqual(
                [item.id for item in offline.graph.nodes],
                [item.id for item in self.run.graph.nodes],
            )
            self.assertEqual(
                [item.id for item in offline.graph.edges],
                [item.id for item in self.run.graph.edges],
            )

    def test_offline_json_rebuild_is_deterministic_and_round_trips(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp)
            export_source_json(self.run, source)
            first = GraphPipeline().build_from_directory(source).graph
            second = GraphPipeline().build_from_directory(source).graph
            self.assertEqual(first.graph_id, second.graph_id)
            self.assertEqual(
                GraphDocument.from_dict(first.to_dict()).to_dict(), first.to_dict()
            )

    def test_offline_export_writes_graph_and_path_artifacts(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "input"
            output = Path(temp) / "output"
            source.mkdir()
            export_source_json(self.run, source)
            result = export_offline_graph(source, output)
            self.assertTrue(
                {
                    "graph.json", "capabilities.json", "graph_summary.json",
                    "attack_paths.json", "path_summary.json",
                    "scored_paths.json", "risk_summary.json",
                    "remediation.json", "remediation_summary.json",
                    "simulation.json", "graph_diff.json", "path_diff.json",
                    "comparison.json", "comparison_summary.json",
                }.issubset({item.name for item in output.iterdir()})
            )
            with (output / "graph.json").open("r", encoding="utf-8") as handle:
                restored = GraphDocument.from_dict(json.load(handle))
            self.assertEqual(restored.graph_id, result.graph.graph_id)

    def test_main_export_includes_graph_artifacts(self):
        with tempfile.TemporaryDirectory() as temp:
            previous = Path.cwd()
            try:
                os.chdir(temp)
                output, _ = export_run(self.run, "Full scan", "ap-southeast-1")
                names = {item.name for item in output.iterdir()}
            finally:
                os.chdir(previous)
            self.assertTrue(
                {"graph.json", "capabilities.json", "graph_summary.json"}.issubset(names)
            )

    def test_missing_offline_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp)
            write_json(source / "resources.json", [])
            with self.assertRaisesRegex(SchemaValidationError, "missing files"):
                GraphPipeline().build_from_directory(source)

    def test_non_array_offline_payload_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp)
            write_json(source / "resources.json", {"resources": []})
            write_json(source / "relationships.json", [])
            write_json(source / "findings.json", [])
            with self.assertRaisesRegex(SchemaValidationError, "JSON array"):
                GraphPipeline().build_from_directory(source)

    def test_multiple_accounts_in_one_offline_snapshot_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp)
            resources = self.run.snapshot.resources_as_dicts()
            extra = Resource(
                resource_type="S3Bucket",
                resource_id="other-account-bucket",
                resource_arn="arn:aws:s3:::other-account-bucket",
                account_id="999999999999",
                region="ap-southeast-1",
            )
            write_json(source / "resources.json", [*resources, extra.to_dict()])
            write_json(source / "relationships.json", self.run.snapshot.relationships_as_dicts())
            write_json(source / "findings.json", self.run.findings)
            with self.assertRaisesRegex(SchemaValidationError, "exactly one account"):
                GraphPipeline().build_from_directory(source)

    def test_detection_gap_never_enters_traversal_set(self):
        gaps = [edge for edge in self.run.graph.edges if edge.edge_type == "HAS_DETECTION_GAP"]
        self.assertTrue(gaps)
        self.assertTrue(all(not edge.traversal_allowed for edge in gaps))

    def test_integration_code_has_no_sdk_or_bfs(self):
        source = inspect.getsource(__import__("core.graph_pipeline", fromlist=["GraphPipeline"])).lower()
        self.assertNotIn("import boto3", source)
        self.assertNotIn("botocore", source)
        self.assertNotIn("breadth_first", source)
        self.assertNotIn("bfs_", source)


if __name__ == "__main__":
    unittest.main()
