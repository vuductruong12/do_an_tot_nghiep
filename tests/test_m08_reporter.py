from __future__ import annotations

import copy
import json
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path

from core.diff_engine import DiffEngine
from core.path_pipeline import PathAnalysisPipeline
from core.remediation_engine import RemediationEngine
from core.reporter import REPORT_MODEL_VERSION, build_report_summary, save_html
from core.risk_score import RiskScoringEngine
from core.pipeline import CollectionRulePipeline
from main import export_run
from rules.network import SecurityGroupOpenSSHWorldRule
from tests.fixture_aws import FixtureSession
from tests.test_m05_integration import combined_fixture, context
from tests.test_m06_path_engine_ap005 import build_ap005_case


PROJECT_ROOT = Path(__file__).resolve().parents[1]
AP005_FIXTURE = PROJECT_ROOT / "tests" / "fixtures" / "m06" / "ap005_positive.json"


class StrictHTMLParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.start_tags: list[str] = []
        self.end_tags: list[str] = []

    def handle_starttag(self, tag, attrs):
        self.start_tags.append(tag)

    def handle_endtag(self, tag):
        self.end_tags.append(tag)


def scan_run(scenario: str, session_id: str, rules=None):
    selected_context = context()
    selected_context.session_id = session_id
    return CollectionRulePipeline(
        FixtureSession(combined_fixture(scenario)), selected_context
    ).evaluate(rules=rules)


def report_arguments(run, comparison=None):
    return {
        "region": "ap-southeast-1",
        "scan_type": "M08 offline verification",
        "scan_manifest": run.manifest(),
        "scan_issues": run.issues_as_dicts(),
        "attack_paths": run.attack_paths,
        "risk_assessments": run.risks,
        "remediation_proposals": run.remediations,
        "what_if_summary": (
            run.what_if_result.summary()
            if run.what_if_result is not None
            else run.manifest()["what_if"]
        ),
        "comparison": comparison,
        "graph_summary": run.graph_result.summary(),
    }


class M08ReporterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.complete = scan_run("misconfigured", "m08-complete")
        cls.partial = scan_run("access_denied", "m08-partial")
        cls.zero = scan_run(
            "normal", "m08-zero", rules=(SecurityGroupOpenSSHWorldRule(),)
        )
        cls.normal = scan_run("normal", "m08-observed-after")
        cls.simulated_comparison = DiffEngine().compare_simulated(
            cls.complete.graph, cls.complete.what_if_result
        ).comparison.to_dict()

    def render(self, run, *, comparison=None, findings=None, paths=None):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "report.html"
        arguments = report_arguments(run, comparison)
        arguments["graph_document"] = run.graph
        if paths is not None:
            arguments["attack_paths"] = paths
        save_html(run.findings if findings is None else findings, filename=path, **arguments)
        return path.read_text(encoding="utf-8")

    def test_summary_counts_match_pipeline_outputs(self):
        summary = build_report_summary(self.complete.findings, **report_arguments(self.complete))
        self.assertEqual(summary["report_model_version"], REPORT_MODEL_VERSION)
        self.assertEqual(summary["findings"]["total"], len(self.complete.findings))
        self.assertEqual(summary["attack_paths"]["total"], len(self.complete.attack_paths))
        self.assertEqual(summary["risk"]["assessment_count"], len(self.complete.risks))
        self.assertEqual(summary["remediation"]["proposal_count"], len(self.complete.remediations))
        self.assertTrue(all(summary["consistency"].values()))

    def test_summary_groups_findings_by_severity_service_and_category(self):
        summary = build_report_summary(self.complete.findings, **report_arguments(self.complete))
        self.assertEqual(sum(summary["findings"]["by_severity"].values()), len(self.complete.findings))
        self.assertEqual(sum(summary["findings"]["by_service"].values()), len(self.complete.findings))
        self.assertEqual(sum(summary["findings"]["by_category"].values()), len(self.complete.findings))

    def test_summary_is_machine_readable_json(self):
        summary = build_report_summary(self.complete.findings, **report_arguments(self.complete))
        restored = json.loads(json.dumps(summary, ensure_ascii=False))
        self.assertEqual(restored["schema_version"], "1.0")
        self.assertEqual(restored["scan"]["account_ids"], ["123456789012"])

    def test_complete_html_has_all_report_sections(self):
        html = self.render(self.complete, comparison=self.simulated_comparison)
        for heading in (
            "1. Executive Summary", "2. Scan Scope", "3. Findings",
            "4. Attack Paths", "5. Graph Summary", "6. Risk Scoring",
            "7. Remediation Priority", "8. Before/After Comparison",
            "9. What-if Impact", "10. Cross-account Paths",
            "11. Appendix: Raw Findings",
        ):
            self.assertIn(heading, html)

    def test_complete_report_exposes_path_reasoning_and_cut_points(self):
        html = self.render(self.complete)
        self.assertIn("Path explanation", html)
        self.assertIn("Assumptions", html)
        self.assertIn("Contributing findings", html)
        self.assertIn("Evidence đầy đủ", html)
        self.assertIn("Recommended cut points", html)
        self.assertIn("Confidence:", html)
        self.assertTrue("CONFIRMED" in html or "POTENTIAL" in html)

    def test_what_if_and_simulated_comparison_are_explicit(self):
        html = self.render(self.complete, comparison=self.simulated_comparison)
        self.assertIn("What-if Impact — SIMULATED", html)
        self.assertIn("AWS chưa được thay đổi", html)
        self.assertIn("comparison mô phỏng", html)
        summary = build_report_summary(
            self.complete.findings,
            **report_arguments(self.complete, self.simulated_comparison),
        )
        self.assertEqual(summary["comparison"]["comparison_type"], "SIMULATED")
        self.assertEqual(
            summary["comparison"]["risk_delta"],
            self.complete.what_if_result.risk_after - self.complete.what_if_result.risk_before,
        )

    def test_observed_diff_counts_are_present(self):
        observed = DiffEngine().compare_observed(
            base_snapshot=self.complete.snapshot,
            target_snapshot=self.normal.snapshot,
            base_findings=self.complete.rule_result.findings,
            target_findings=self.normal.rule_result.findings,
            base_graph=self.complete.graph,
            target_graph=self.normal.graph,
            base_paths=self.complete.path_result,
            target_paths=self.normal.path_result,
            base_risks=self.complete.risk_result,
            target_risks=self.normal.risk_result,
        ).comparison.to_dict()
        summary = build_report_summary(
            self.normal.findings, **report_arguments(self.normal, observed)
        )
        self.assertEqual(summary["comparison"]["comparison_type"], "OBSERVED_BEFORE_AFTER")
        self.assertGreater(summary["comparison"]["findings"]["removed"], 0)
        html = self.render(self.normal, comparison=observed)
        self.assertIn("OBSERVED_BEFORE_AFTER", html)
        self.assertNotIn("comparison mô phỏng", html)

    def test_partial_report_has_prominent_warning_and_coverage_details(self):
        html = self.render(self.partial)
        self.assertIn("Scan không đầy đủ", html)
        self.assertIn("Không thể kết luận", html)
        self.assertIn("PARTIAL", html)
        self.assertIn("Scan issues", html)
        self.assertNotIn("hệ thống đang an toàn", html.lower())

    def test_zero_finding_complete_report_is_scope_aware(self):
        self.assertEqual(self.zero.findings, [])
        self.assertTrue(self.zero.coverage_complete)
        html = self.render(self.zero)
        self.assertIn("Không phát hiện finding trong phạm vi đã đánh giá", html)
        self.assertIn("Coverage complete: True", html)
        self.assertNotIn("hệ thống đang an toàn", html.lower())

    def test_html_escapes_all_attacker_controlled_text(self):
        finding = copy.deepcopy(self.complete.findings[0])
        payload = '<script>alert("m08")</script><img src=x onerror=alert(1)>'
        finding["title"] = payload
        finding["description"] = payload
        finding["resource_name"] = payload
        finding["evidence"] = {"payload": payload}
        path = copy.deepcopy(self.complete.attack_paths[0])
        path["name"] = payload
        path["severity"] = payload
        html = self.render(self.complete, findings=[finding], paths=[path])
        self.assertNotIn("<script>", html.lower())
        self.assertNotIn("<img src=x", html.lower())
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", html)
        self.assertIn('class="card unknown"', html)

    def test_html_has_no_dynamic_javascript(self):
        html = self.render(self.complete)
        self.assertNotIn("<script", html.lower())
        self.assertNotIn("javascript:", html.lower())

    def test_html_is_parseable_and_has_balanced_document_tags(self):
        html = self.render(self.complete)
        parser = StrictHTMLParser()
        parser.feed(html)
        self.assertEqual(parser.start_tags.count("html"), 1)
        self.assertEqual(parser.end_tags.count("html"), 1)
        self.assertEqual(parser.start_tags.count("body"), 1)
        self.assertEqual(parser.end_tags.count("body"), 1)

    def test_collector_and_rule_coverage_statuses_are_rendered(self):
        html = self.render(self.partial)
        for collector in ("ec2_sg", "iam", "s3", "detection"):
            self.assertIn(collector, html)
        self.assertIn("Collector/plugin coverage", html)
        self.assertIn("Rule coverage", html)

    def test_cross_account_report_shows_boundary_and_accounts(self):
        fixture = json.loads(AP005_FIXTURE.read_text(encoding="utf-8"))
        graph, *_ = build_ap005_case(fixture)
        paths = PathAnalysisPipeline().analyze(graph, [])
        risks = RiskScoringEngine().score_paths(graph, paths.paths, [])
        remediation = RemediationEngine().propose(graph, paths.paths, [], risks.assessments)
        manifest = {
            "run_id": "m08-cross-account",
            "status": "SUCCESS",
            "coverage_complete": True,
            "finding_count": 0,
            "requested_rule_ids": ["AP-005"],
            "context": {"regions": ["us-east-1"]},
            "inventory": {"collectors": []},
            "rule_evaluations": [],
            "attack_paths": paths.summary(),
        }
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        output = Path(folder.name) / "cross.html"
        save_html(
            [], filename=output, region="us-east-1", scan_type="Cross-account",
            scan_manifest=manifest,
            attack_paths=[item.to_dict() for item in paths.paths],
            risk_assessments=[item.to_dict() for item in risks.assessments],
            remediation_proposals=[item.to_dict() for item in remediation.proposals],
            graph_summary={"graph_id": graph.graph_id, "summary": graph.summary,
                           "account_ids": graph.account_ids, "regions": graph.regions},
            graph_document=graph,
        )
        html = output.read_text(encoding="utf-8")
        self.assertIn("Cross-account boundary", html)
        self.assertIn("Source account:", html)
        self.assertIn("Target account:", html)
        self.assertIn(fixture["account_a"], html)
        self.assertIn(fixture["account_b"], html)
        self.assertIn("AP-005", html)

    def test_export_run_writes_summary_and_complete_bundle(self):
        with tempfile.TemporaryDirectory() as folder:
            output, html_path = export_run(
                self.complete,
                "M08 offline verification",
                "ap-southeast-1",
                output_dir=Path(folder) / "complete_report",
            )
            names = {item.name for item in output.iterdir()}
            summary = json.loads((output / "summary.json").read_text(encoding="utf-8"))
        self.assertIn("summary.json", names)
        self.assertIn("scan_report.html", names)
        self.assertTrue(html_path.name == "scan_report.html")
        self.assertTrue(all(summary["consistency"].values()))

    def test_export_run_supports_partial_and_zero_finding_bundles(self):
        with tempfile.TemporaryDirectory() as folder:
            partial_dir, _ = export_run(
                self.partial, "M08 partial", "ap-southeast-1",
                output_dir=Path(folder) / "partial_report",
            )
            zero_dir, _ = export_run(
                self.zero, "M08 zero finding", "ap-southeast-1",
                output_dir=Path(folder) / "zero_finding_report",
            )
            partial_summary = json.loads((partial_dir / "summary.json").read_text(encoding="utf-8"))
            zero_summary = json.loads((zero_dir / "summary.json").read_text(encoding="utf-8"))
            zero_comparison = json.loads((zero_dir / "comparison.json").read_text(encoding="utf-8"))
        self.assertFalse(partial_summary["scan"]["coverage_complete"])
        self.assertEqual(partial_summary["scan"]["status"], "PARTIAL")
        self.assertEqual(zero_summary["findings"]["total"], 0)
        self.assertTrue(zero_summary["scan"]["coverage_complete"])
        self.assertEqual(zero_comparison["status"], "NOT_AVAILABLE")


if __name__ == "__main__":
    unittest.main()
