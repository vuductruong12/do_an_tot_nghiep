from __future__ import annotations

import copy
import inspect
import json
import os
import tempfile
import unittest
from pathlib import Path

from core.diff_engine import DIFF_MODEL_VERSION, DiffEngine
from core.diff_schema import ComparisonType, GraphDiff, PathDiff, SnapshotDiff
from core.graph_schema import GraphDocument
from core.path_pipeline import PathAnalysisPipeline
from core.pipeline import CollectionRulePipeline
from core.risk_score import RiskScoringEngine
from core.schemas import SchemaValidationError
from core.simulation_schema import SimulationOperation, SimulationPatch
from core.what_if_engine import WhatIfEngine
from main import export_run
from scripts.build_graph_offline import export_offline_graph
from scripts.compare_analysis_offline import compare_directories
from tests.fixture_aws import FixtureSession
from tests.test_m05_integration import combined_fixture, context, export_source_json
from tests.test_m06_path_engine_ap005 import build_ap005_case


PROJECT_ROOT = Path(__file__).resolve().parents[1]
M06_FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "m06"


def load_json(path: Path):
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def scan_run(scenario: str, session_id: str):
    selected_context = context()
    selected_context.session_id = session_id
    session = FixtureSession(combined_fixture(scenario))
    return session, CollectionRulePipeline(session, selected_context).evaluate()


def graph_without_edge(graph: GraphDocument, edge_id: str) -> GraphDocument:
    payload = copy.deepcopy(graph.to_dict())
    payload["edges"] = [item for item in payload["edges"] if item["id"] != edge_id]
    payload["summary"]["edge_count"] = len(payload["edges"])
    payload["graph_id"] = None
    return GraphDocument.from_dict(payload)


class M07DiffIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.session, cls.baseline_run = scan_run("misconfigured", "snapshot-m07-5-before")
        cls.normal_session, cls.normal_run = scan_run("normal", "snapshot-m07-5-after")
        cls.engine = DiffEngine()

    def test_entity_diff_classifies_added_removed_changed_and_remaining(self):
        base = [
            {"id": "one", "value": 1},
            {"id": "two", "value": 2},
            {"id": "same", "value": 3},
        ]
        target = [
            {"id": "two", "value": 20},
            {"id": "same", "value": 3},
            {"id": "four", "value": 4},
        ]
        result = self.engine.entity_diff(base, target)
        self.assertEqual(result.added_ids, ["four"])
        self.assertEqual(result.removed_ids, ["one"])
        self.assertEqual(result.remaining_ids, ["same", "two"])
        self.assertEqual([item.entity_id for item in result.changed], ["two"])
        self.assertEqual(result.changed[0].changed_fields, ["value"])

    def test_volatile_observation_metadata_does_not_create_false_change(self):
        before = [{
            "id": "resource-1",
            "properties": {"enabled": True},
            "observed_at": "2026-09-06T00:00:00Z",
            "source_snapshot_ids": ["before"],
        }]
        after = copy.deepcopy(before)
        after[0]["observed_at"] = "2026-09-07T00:00:00Z"
        after[0]["source_snapshot_ids"] = ["after"]
        result = self.engine.entity_diff(before, after)
        self.assertEqual(result.changed, [])
        self.assertEqual(result.remaining_ids, ["resource-1"])

    def test_nested_property_change_is_reported_as_changed_not_added(self):
        payload = copy.deepcopy(self.baseline_run.graph.to_dict())
        node = next(item for item in payload["nodes"] if item["node_type"] == "EC2Instance")
        node_id = node["id"]
        node["properties"]["m07_diff_marker"] = "after"
        target = GraphDocument.from_dict(payload)
        result = self.engine.graph_diff(self.baseline_run.graph, target)
        self.assertEqual(result.base_graph_id, result.target_graph_id)
        self.assertNotIn(node_id, result.nodes.added_ids)
        changed = next(item for item in result.nodes.changed if item.entity_id == node_id)
        self.assertIn("properties", changed.changed_fields)

    def test_simulated_comparison_is_labeled_and_has_no_snapshot_diff(self):
        simulation = self.baseline_run.what_if_result
        self.assertIsNotNone(simulation)
        result = self.engine.compare_simulated(self.baseline_run.graph, simulation)
        self.assertEqual(result.comparison.comparison_type, ComparisonType.SIMULATED)
        self.assertIsNone(result.snapshot_diff)
        self.assertEqual(result.comparison.risk_delta, simulation.risk_after - simulation.risk_before)
        self.assertEqual(len(result.path_diff.paths.removed_ids), 1)
        self.assertEqual(result.path_diff.paths.changed, [])
        self.assertEqual(result.summary()["diff_model_version"], DIFF_MODEL_VERSION)

    def test_detection_only_diff_keeps_paths_but_marks_context_changed(self):
        cloudtrail_finding = next(
            item for item in self.baseline_run.rule_result.findings
            if item["service"].upper() == "CLOUDTRAIL"
        )
        gap_edge = next(
            item for item in self.baseline_run.graph.edges
            if item.edge_type == "HAS_DETECTION_GAP"
            and cloudtrail_finding["id"] in item.finding_ids
        )
        patch = SimulationPatch(
            self.baseline_run.graph.graph_id,
            [SimulationOperation("ENABLE_DETECTION_CONTROL", [gap_edge.source_id], [])],
        )
        simulation = WhatIfEngine().simulate(
            self.baseline_run.graph, self.baseline_run.rule_result.findings, patch
        )
        result = self.engine.compare_simulated(self.baseline_run.graph, simulation)
        self.assertEqual(result.path_diff.paths.added_ids, [])
        self.assertEqual(result.path_diff.paths.removed_ids, [])
        self.assertEqual(len(result.path_diff.paths.remaining_ids), 2)
        self.assertEqual(len(result.path_diff.paths.changed), 2)
        self.assertLess(result.comparison.risk_after, result.comparison.risk_before)

    def test_observed_comparison_contains_snapshot_graph_path_and_risk_diff(self):
        result = self.engine.compare_observed(
            base_snapshot=self.baseline_run.snapshot,
            target_snapshot=self.normal_run.snapshot,
            base_findings=self.baseline_run.rule_result.findings,
            target_findings=self.normal_run.rule_result.findings,
            base_graph=self.baseline_run.graph,
            target_graph=self.normal_run.graph,
            base_paths=self.baseline_run.path_result,
            target_paths=self.normal_run.path_result,
            base_risks=self.baseline_run.risk_result,
            target_risks=self.normal_run.risk_result,
        )
        self.assertEqual(
            result.comparison.comparison_type,
            ComparisonType.OBSERVED_BEFORE_AFTER,
        )
        self.assertIsNotNone(result.snapshot_diff)
        self.assertGreater(len(result.snapshot_diff.findings.removed_ids), 0)
        self.assertGreater(len(result.path_diff.paths.removed_ids), 0)
        self.assertLessEqual(result.comparison.risk_after, result.comparison.risk_before)

    def test_diff_schema_round_trip_preserves_engine_output(self):
        result = self.engine.compare_simulated(self.baseline_run.graph, self.baseline_run.what_if_result)
        self.assertEqual(
            GraphDiff.from_dict(result.graph_diff.to_dict()).to_dict(),
            result.graph_diff.to_dict(),
        )
        self.assertEqual(
            PathDiff.from_dict(result.path_diff.to_dict()).to_dict(),
            result.path_diff.to_dict(),
        )
        observed = self.engine.snapshot_diff(
            self.baseline_run.snapshot,
            self.normal_run.snapshot,
            self.baseline_run.rule_result.findings,
            self.normal_run.rule_result.findings,
        )
        self.assertEqual(SnapshotDiff.from_dict(observed.to_dict()).to_dict(), observed.to_dict())

    def test_diff_identity_is_deterministic_across_generated_time(self):
        first = self.engine.compare_simulated(self.baseline_run.graph, self.baseline_run.what_if_result)
        second = self.engine.compare_simulated(self.baseline_run.graph, self.baseline_run.what_if_result)
        self.assertEqual(first.graph_diff.id, second.graph_diff.id)
        self.assertEqual(first.path_diff.id, second.path_diff.id)
        self.assertEqual(first.comparison.id, second.comparison.id)

    def test_cross_account_path_is_removed_by_global_id_not_resource_name(self):
        fixture = load_json(M06_FIXTURES / "ap005_positive.json")
        graph, *_ = build_ap005_case(fixture)
        base_paths = PathAnalysisPipeline().analyze(graph, [])
        path = next(item for item in base_paths.paths if item.path_rule_id == "AP-005")
        target_graph = graph_without_edge(graph, path.path_edge_ids[0])
        target_paths = PathAnalysisPipeline().analyze(target_graph, [])
        result = self.engine.path_diff(base_paths, target_paths)
        self.assertEqual(result.paths.removed_ids, [path.id])
        self.assertEqual(result.paths.added_ids, [])
        self.assertTrue(path.cross_account)
        self.assertEqual(len(path.account_ids), 2)

    def test_duplicate_ids_and_wrong_input_types_are_rejected(self):
        with self.assertRaisesRegex(SchemaValidationError, "duplicate"):
            self.engine.entity_diff(
                [{"id": "same"}, {"id": "same"}], [], label="fixture"
            )
        with self.assertRaisesRegex(SchemaValidationError, "GraphDocument"):
            self.engine.graph_diff({}, self.baseline_run.graph)

    def test_observed_comparison_rejects_risk_from_another_graph(self):
        wrong = RiskScoringEngine().score_paths(
            self.normal_run.graph,
            self.normal_run.path_result.paths,
            self.normal_run.rule_result.findings,
        )
        with self.assertRaisesRegex(SchemaValidationError, "risk graph IDs"):
            self.engine.compare_observed(
                base_snapshot=self.baseline_run.snapshot,
                target_snapshot=self.normal_run.snapshot,
                base_findings=self.baseline_run.rule_result.findings,
                target_findings=self.normal_run.rule_result.findings,
                base_graph=self.baseline_run.graph,
                target_graph=self.normal_run.graph,
                base_paths=self.baseline_run.path_result,
                target_paths=self.normal_run.path_result,
                base_risks=wrong,
                target_risks=self.normal_run.risk_result,
            )

    def test_pipeline_integrates_risk_remediation_and_prioritized_what_if(self):
        self.assertEqual(len(self.baseline_run.risk_result.assessments), len(self.baseline_run.path_result.paths))
        self.assertGreater(len(self.baseline_run.remediation_result.proposals), 0)
        self.assertIsNotNone(self.baseline_run.what_if_result)
        self.assertEqual(self.baseline_run.what_if_result.to_dict()["result_type"], "SIMULATED")
        manifest = self.baseline_run.manifest()
        self.assertIn("risk", manifest)
        self.assertIn("remediation", manifest)
        self.assertEqual(manifest["what_if"]["result_type"], "SIMULATED")

    def test_pipeline_with_no_paths_exports_explicit_no_simulation_status(self):
        self.assertEqual(self.normal_run.path_result.paths, ())
        self.assertIsNone(self.normal_run.what_if_result)
        self.assertEqual(self.normal_run.manifest()["what_if"]["status"], "NOT_AVAILABLE")

    def test_main_export_writes_all_m07_outputs_and_html_sections(self):
        with tempfile.TemporaryDirectory() as temp:
            previous = Path.cwd()
            try:
                os.chdir(temp)
                output, html_path = export_run(self.baseline_run, "Full scan", "ap-southeast-1")
                names = {item.name for item in output.iterdir()}
                html = html_path.read_text(encoding="utf-8")
                comparison = load_json(output / "comparison.json")
            finally:
                os.chdir(previous)
        self.assertTrue({
            "scored_paths.json", "risk_summary.json", "remediation.json",
            "remediation_summary.json", "simulation.json", "graph_diff.json",
            "path_diff.json", "comparison.json", "comparison_summary.json",
        }.issubset(names))
        self.assertEqual(comparison["comparison_type"], "SIMULATED")
        self.assertIn("Risk Scoring", html)
        self.assertIn("Remediation Priority", html)
        self.assertIn("What-if Impact — SIMULATED", html)
        self.assertIn("không phải trạng thái AWS đã quan sát", html)

    def test_no_path_main_export_still_writes_simulation_status(self):
        with tempfile.TemporaryDirectory() as temp:
            previous = Path.cwd()
            try:
                os.chdir(temp)
                output, _ = export_run(self.normal_run, "Full scan", "ap-southeast-1")
                payload = load_json(output / "simulation.json")
            finally:
                os.chdir(previous)
        self.assertEqual(payload["result_type"], "SIMULATED")
        self.assertEqual(payload["status"], "NOT_AVAILABLE")

    def test_offline_rebuild_exports_integrated_m07_outputs_without_aws(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "input"
            output = Path(temp) / "output"
            source.mkdir()
            export_source_json(self.baseline_run, source)
            calls_before = list(self.session.call_log)
            export_offline_graph(source, output)
            self.assertEqual(self.session.call_log, calls_before)
            names = {item.name for item in output.iterdir()}
        self.assertTrue({
            "scored_paths.json", "remediation.json", "simulation.json",
            "graph_diff.json", "path_diff.json", "comparison.json",
        }.issubset(names))

    def test_observed_directory_comparison_exports_all_diff_files_without_aws(self):
        with tempfile.TemporaryDirectory() as temp:
            before = Path(temp) / "before"
            after = Path(temp) / "after"
            output = Path(temp) / "diff"
            before.mkdir()
            after.mkdir()
            export_source_json(self.baseline_run, before)
            export_source_json(self.normal_run, after)
            before_calls = list(self.session.call_log)
            after_calls = list(self.normal_session.call_log)
            result = compare_directories(before, after, output)
            self.assertEqual(self.session.call_log, before_calls)
            self.assertEqual(self.normal_session.call_log, after_calls)
            names = {item.name for item in output.iterdir()}
        self.assertEqual(
            names,
            {"snapshot_diff.json", "graph_diff.json", "path_diff.json", "comparison.json", "comparison_summary.json"},
        )
        self.assertEqual(result.comparison.comparison_type, ComparisonType.OBSERVED_BEFORE_AFTER)

    def test_diff_does_not_mutate_inputs(self):
        graph_before = copy.deepcopy(self.baseline_run.graph.to_dict())
        paths_before = copy.deepcopy(self.baseline_run.path_result.to_dict())
        self.engine.compare_simulated(self.baseline_run.graph, self.baseline_run.what_if_result)
        self.assertEqual(self.baseline_run.graph.to_dict(), graph_before)
        self.assertEqual(self.baseline_run.path_result.to_dict(), paths_before)

    def test_diff_stage_has_no_aws_sdk_dependency_or_calls(self):
        calls_before = list(self.session.call_log)
        self.engine.compare_simulated(self.baseline_run.graph, self.baseline_run.what_if_result)
        self.assertEqual(self.session.call_log, calls_before)
        source = inspect.getsource(__import__("core.diff_engine", fromlist=["DiffEngine"])).lower()
        self.assertNotIn("boto3", source)
        self.assertNotIn("botocore", source)


if __name__ == "__main__":
    unittest.main()

