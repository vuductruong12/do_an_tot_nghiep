import inspect
import json
import os
import tempfile
import unittest
from pathlib import Path

from core.path_engine import PathEngine
from core.path_pipeline import PathAnalysisPipeline
from core.schemas import Finding, SchemaValidationError
from main import export_run
from rules.detection import DETECTION_RULES
from scripts.build_graph_offline import export_offline_graph
from tests.fixture_aws import FixtureSession
from tests.test_m05_integration import combined_fixture, context, export_source_json
from tests.test_m06_path_engine_ap005 import build_ap005_case


PROJECT_ROOT = Path(__file__).resolve().parents[1]
M06_FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "m06"
NOW = "2026-09-06T10:00:00Z"


def load_json(path):
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def detection_finding(account, region, *, service="GuardDuty", rule_id="TEST_GAP"):
    category = "LOGGING_MONITORING" if service == "CloudTrail" else "THREAT_DETECTION"
    return Finding(
        rule_id=rule_id,
        rule_version="1.0.0",
        title="Synthetic detection gap",
        service=service,
        resource_type=f"{service}Configuration",
        resource_id=f"{service.lower()}:{region}",
        account_id=account,
        region=region,
        severity="HIGH",
        category=category,
        confidence="HIGH",
        description="Fixture detection context.",
        tags=["detection_gap"],
        attack_effect="reduced_detection_visibility",
        observed_at=NOW,
    )


class M06IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.session = FixtureSession(combined_fixture("misconfigured"))
        from core.pipeline import CollectionRulePipeline
        self.run = CollectionRulePipeline(self.session, context()).evaluate()

    def test_pipeline_runs_all_official_templates_in_stable_order(self):
        result = self.run.path_result
        self.assertEqual(
            [item.path_rule_id for item in result.templates],
            ["AP-001", "AP-002", "AP-003", "AP-004", "AP-005"],
        )
        self.assertEqual([item.path_rule_id for item in result.paths], ["AP-001", "AP-002"])
        self.assertEqual(len({item.id for item in result.paths}), len(result.paths))

    def test_detection_context_is_attached_only_after_path_exists(self):
        result = self.run.path_result
        gap_ids = sorted(
            item["id"] for item in self.run.findings
            if item["category"] in {"LOGGING_MONITORING", "THREAT_DETECTION"}
        )
        self.assertEqual(len(gap_ids), 2)
        for path in result.paths:
            self.assertEqual(path.detection_context, gap_ids)
            self.assertTrue(set(path.detection_context).isdisjoint(path.contributing_findings))
            self.assertNotIn("HAS_DETECTION_GAP", {
                step["edge_type"] for step in path.evidence["steps"]
            })

    def test_detection_context_does_not_change_path_identity_or_trace(self):
        path = self.run.path_result.paths[0]
        template = next(
            item for item in self.run.path_result.templates
            if item.path_rule_id == path.path_rule_id
        )
        raw = PathEngine().find_paths(self.run.graph, template)[0]
        self.assertEqual(path.id, raw.id)
        self.assertEqual(path.path_node_ids, raw.path_node_ids)
        self.assertEqual(path.path_edge_ids, raw.path_edge_ids)
        self.assertEqual(raw.detection_context, [])

    def test_detection_only_evaluation_creates_no_orphan_context(self):
        from core.pipeline import CollectionRulePipeline
        session = FixtureSession(combined_fixture("misconfigured"))
        run = CollectionRulePipeline(session, context()).evaluate(DETECTION_RULES)
        self.assertEqual(run.path_result.paths, ())
        self.assertEqual(run.path_result.summary()["paths_with_detection_context"], 0)
        self.assertEqual(run.path_result.summary()["detection_context_link_count"], 0)

    def test_guardduty_is_region_scoped_while_cloudtrail_is_account_scoped(self):
        raw_template = self.run.path_result.templates[0]
        raw_path = PathEngine().find_paths(self.run.graph, raw_template)[0]
        account = self.run.context.account_id
        findings = [
            detection_finding(account, "us-east-1", service="GuardDuty", rule_id="GD_OTHER_REGION"),
            detection_finding(account, "us-east-1", service="CloudTrail", rule_id="CT_ACCOUNT"),
        ]
        result = PathAnalysisPipeline(templates=[raw_template]).analyze(self.run.graph, findings)
        self.assertEqual(result.paths[0].id, raw_path.id)
        self.assertEqual(result.paths[0].detection_context, [findings[1].id])
        context_evidence = result.paths[0].evidence["detection_context"][findings[1].id]
        self.assertEqual(context_evidence["scope_match"], "ACCOUNT")

    def test_cross_account_path_receives_context_from_both_accounts(self):
        fixture = load_json(M06_FIXTURES / "ap005_positive.json")
        graph, _, _, _, _, _ = build_ap005_case(fixture)
        findings = [
            detection_finding(fixture["account_a"], "ap-southeast-1", rule_id="GAP_A"),
            detection_finding(fixture["account_b"], "ap-southeast-1", rule_id="GAP_B"),
            detection_finding("999999999999", "ap-southeast-1", rule_id="GAP_OTHER"),
        ]
        result = PathAnalysisPipeline().analyze(graph, findings)
        self.assertEqual([item.path_rule_id for item in result.paths], ["AP-005"])
        self.assertEqual(
            result.paths[0].detection_context,
            sorted([findings[0].id, findings[1].id]),
        )

    def test_manifest_and_summaries_expose_path_coverage(self):
        manifest = self.run.manifest()
        summary = manifest["attack_paths"]
        self.assertEqual(summary["template_count"], 5)
        self.assertEqual(summary["path_count"], 2)
        self.assertEqual(summary["by_rule_id"]["AP-001"], 1)
        self.assertEqual(summary["by_rule_id"]["AP-005"], 0)
        self.assertEqual(summary["paths_with_detection_context"], 2)
        self.assertEqual(summary["detection_context_link_count"], 4)

    def test_main_export_writes_path_json_and_html_section(self):
        with tempfile.TemporaryDirectory() as temp:
            previous = Path.cwd()
            try:
                os.chdir(temp)
                output, html_path = export_run(self.run, "Full scan", "ap-southeast-1")
                with (output / "attack_paths.json").open("r", encoding="utf-8") as handle:
                    paths = json.load(handle)
                with (output / "path_summary.json").open("r", encoding="utf-8") as handle:
                    summary = json.load(handle)
                html = html_path.read_text(encoding="utf-8")
            finally:
                os.chdir(previous)
        self.assertEqual(paths["path_count"], 2)
        self.assertEqual(summary["path_count"], 2)
        self.assertIn("Attack Paths (2)", html)
        self.assertIn("Detection Context", html)

    def test_offline_rebuild_exports_the_same_paths_without_aws(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "input"
            output = Path(temp) / "output"
            source.mkdir()
            export_source_json(self.run, source)
            calls_before = list(self.session.call_log)
            export_offline_graph(source, output)
            self.assertEqual(self.session.call_log, calls_before)
            paths = load_json(output / "attack_paths.json")
            summary = load_json(output / "path_summary.json")
        self.assertEqual(paths["path_count"], len(self.run.path_result.paths))
        self.assertEqual(summary["evaluated_rule_ids"], [
            "AP-001", "AP-002", "AP-003", "AP-004", "AP-005"
        ])

    def test_path_stage_makes_no_additional_fixture_api_calls(self):
        calls_before = list(self.session.call_log)
        PathAnalysisPipeline().analyze(self.run.graph, self.run.rule_result.findings)
        self.assertEqual(self.session.call_log, calls_before)

    def test_pipeline_rejects_duplicate_template_rule_ids(self):
        template = self.run.path_result.templates[0]
        with self.assertRaisesRegex(SchemaValidationError, "unique"):
            PathAnalysisPipeline(templates=[template, template])

    def test_catalog_integration_deduplicates_repeated_path_ids(self):
        template = self.run.path_result.templates[0]
        path = PathEngine().find_paths(self.run.graph, template)[0]

        class DuplicateEngine:
            @staticmethod
            def find_paths(graph, selected_template):
                return [path, path]

        result = PathAnalysisPipeline(
            templates=[template], engine=DuplicateEngine()
        ).analyze(self.run.graph, self.run.rule_result.findings)
        self.assertEqual(len(result.paths), 1)
        self.assertEqual(result.paths[0].id, path.id)

    def test_path_pipeline_has_no_aws_sdk_dependency(self):
        source = inspect.getsource(
            __import__("core.path_pipeline", fromlist=["PathAnalysisPipeline"])
        ).lower()
        self.assertNotIn("boto3", source)
        self.assertNotIn("botocore", source)


if __name__ == "__main__":
    unittest.main()
