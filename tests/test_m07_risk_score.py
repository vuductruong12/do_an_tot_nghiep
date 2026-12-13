from __future__ import annotations

import copy
import inspect
import json
import unittest
from pathlib import Path

from core.path_engine import PathEngine
from core.path_pipeline import PathAnalysisPipeline
from core.path_schema import AttackPathResult
from core.pipeline import CollectionRulePipeline
from core.risk_schema import RiskAssessment
from core.risk_score import RiskScoringEngine
from core.schemas import SchemaValidationError
from tests.fixture_aws import FixtureSession
from tests.test_m05_integration import combined_fixture, context
from tests.test_m06_integration import detection_finding
from tests.test_m06_path_engine_ap003 import build_ap003_case, ap003_template
from tests.test_m06_path_engine_ap004 import build_ap004_case, ap004_template
from tests.test_m06_path_engine_ap005 import build_ap005_case, ap005_template


PROJECT_ROOT = Path(__file__).resolve().parents[1]
M06_FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "m06"


def load_fixture(name: str):
    with (M06_FIXTURES / name).open("r", encoding="utf-8") as handle:
        return json.load(handle)


class M07RiskScoringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.session = FixtureSession(combined_fixture("misconfigured"))
        cls.scan_run = CollectionRulePipeline(cls.session, context()).evaluate()
        cls.engine = RiskScoringEngine()

    def assessment_by_rule(self, result, paths):
        rules = {item.id: item.path_rule_id for item in paths}
        return {rules[item.path_id]: item for item in result.assessments}

    def test_full_fixture_scores_ap001_and_ap002_in_descending_order(self):
        result = self.engine.score_paths(
            self.scan_run.graph,
            self.scan_run.path_result.paths,
            self.scan_run.rule_result.findings,
        )
        by_rule = self.assessment_by_rule(result, self.scan_run.path_result.paths)
        self.assertEqual([item.score for item in result.assessments], [86, 84])
        self.assertEqual(by_rule["AP-001"].score, 84)
        self.assertEqual(by_rule["AP-002"].score, 86)
        self.assertTrue(all(item.severity.value == "CRITICAL" for item in result.assessments))
        self.assertEqual(result.summary()["average_score"], 85.0)

    def test_components_and_formula_are_explainable_and_normalized(self):
        assessment = self.engine.score_paths(
            self.scan_run.graph,
            self.scan_run.path_result.paths,
            self.scan_run.rule_result.findings,
        ).assessments[0]
        self.assertEqual(
            set(assessment.components),
            {
                "exposure",
                "likelihood",
                "impact",
                "asset_value",
                "detection_gap",
                "confidence",
                "assumption_penalty",
            },
        )
        self.assertTrue(all(0 <= value <= 100 for value in assessment.components.values()))
        self.assertEqual(len(assessment.rationale), 8)
        self.assertIn("component weights", assessment.rationale[-1])
        self.assertEqual(
            RiskAssessment.from_dict(assessment.to_dict()).to_dict(),
            assessment.to_dict(),
        )

    def test_detection_causes_are_deduplicated_by_service(self):
        template = self.scan_run.path_result.templates[0]
        raw_path = PathEngine().find_paths(self.scan_run.graph, template)[0]
        account = raw_path.account_ids[0]
        cloudtrail_a = detection_finding(
            account, "ap-southeast-1", service="CloudTrail", rule_id="CT_A"
        )
        cloudtrail_b = detection_finding(
            account, "ap-southeast-1", service="CloudTrail", rule_id="CT_B"
        )
        one = PathAnalysisPipeline(templates=[template]).analyze(
            self.scan_run.graph, [cloudtrail_a]
        ).paths[0]
        duplicate = PathAnalysisPipeline(templates=[template]).analyze(
            self.scan_run.graph, [cloudtrail_a, cloudtrail_b]
        ).paths[0]
        self.assertEqual(self.engine.score_path(self.scan_run.graph, one, [cloudtrail_a]).components["detection_gap"], 60)
        duplicate_score = self.engine.score_path(
            self.scan_run.graph, duplicate, [cloudtrail_a, cloudtrail_b]
        )
        self.assertEqual(duplicate_score.components["detection_gap"], 60)
        self.assertTrue({cloudtrail_a.id, cloudtrail_b.id}.issubset(
            duplicate_score.contributing_finding_ids
        ))

    def test_distinct_detection_services_combine_once_each(self):
        assessment = self.engine.score_paths(
            self.scan_run.graph,
            self.scan_run.path_result.paths,
            self.scan_run.rule_result.findings,
        ).assessments[0]
        self.assertEqual(assessment.components["detection_gap"], 100)
        self.assertIn("CLOUDTRAIL, GUARDDUTY", assessment.rationale[4])

    def test_missing_detection_details_become_assumption_not_invented_score(self):
        original = self.scan_run.path_result.paths[0]
        payload = original.to_dict()
        payload["detection_context"] = ["finding-not-loaded"]
        path = AttackPathResult.from_dict(payload)
        assessment = self.engine.score_path(self.scan_run.graph, path)
        self.assertEqual(assessment.components["detection_gap"], 0)
        self.assertEqual(assessment.components["assumption_penalty"], 20)
        self.assertTrue(any("finding-not-loaded" in item for item in assessment.assumptions))

    def test_assumptions_and_potential_status_lower_equivalent_ap005(self):
        fixture = load_fixture("ap005_positive.json")
        confirmed_graph, *_ = build_ap005_case(fixture)
        confirmed_path = PathEngine().find_paths(confirmed_graph, ap005_template())[0]
        conditional_graph, *_ = build_ap005_case(
            fixture,
            {"trust_condition": {"StringEquals": {"sts:ExternalId": "expected"}}},
        )
        conditional_path = PathEngine().find_paths(conditional_graph, ap005_template())[0]
        confirmed = self.engine.score_path(confirmed_graph, confirmed_path)
        conditional = self.engine.score_path(conditional_graph, conditional_path)
        self.assertEqual((confirmed.score, confirmed.severity.value), (80, "CRITICAL"))
        self.assertEqual((conditional.score, conditional.severity.value), (71, "HIGH"))
        self.assertLess(conditional.score, confirmed.score)
        self.assertGreater(
            conditional.components["assumption_penalty"],
            confirmed.components["assumption_penalty"],
        )

    def test_official_ap003_ap004_and_ap005_have_expected_scores(self):
        ap003_graph, _ = build_ap003_case(load_fixture("ap003_positive.json"))
        ap003 = PathEngine().find_paths(ap003_graph, ap003_template())[0]
        ap004_graph, _, ap004_findings = build_ap004_case(
            load_fixture("ap004_positive.json")
        )
        ap004 = PathEngine().find_paths(ap004_graph, ap004_template())[0]
        ap005_graph, *_ = build_ap005_case(load_fixture("ap005_positive.json"))
        ap005 = PathEngine().find_paths(ap005_graph, ap005_template())[0]
        scored = {
            "AP-003": self.engine.score_path(ap003_graph, ap003).score,
            "AP-004": self.engine.score_path(ap004_graph, ap004, ap004_findings).score,
            "AP-005": self.engine.score_path(ap005_graph, ap005).score,
        }
        self.assertEqual(scored, {"AP-003": 68, "AP-004": 71, "AP-005": 80})

    def test_sensitive_target_receives_maximum_asset_value(self):
        graph, _ = build_ap003_case(load_fixture("ap003_positive.json"))
        path = PathEngine().find_paths(graph, ap003_template())[0]
        self.assertEqual(self.engine.score_path(graph, path).components["asset_value"], 100)

    def test_repeated_scoring_is_deterministic_except_assessment_time(self):
        path = self.scan_run.path_result.paths[0]
        first = self.engine.score_path(
            self.scan_run.graph, path, self.scan_run.rule_result.findings
        )
        second = self.engine.score_path(
            self.scan_run.graph, path, self.scan_run.rule_result.findings
        )
        first_payload = first.to_dict()
        second_payload = second.to_dict()
        first_payload.pop("assessed_at")
        second_payload.pop("assessed_at")
        self.assertEqual(first_payload, second_payload)
        self.assertEqual(first.id, second.id)
        self.assertEqual(first.path_id, path.id)

    def test_scoring_does_not_mutate_path_status_identity_or_evidence(self):
        path = self.scan_run.path_result.paths[0]
        before = copy.deepcopy(path.to_dict())
        self.engine.score_path(self.scan_run.graph, path, self.scan_run.rule_result.findings)
        self.assertEqual(path.to_dict(), before)

    def test_duplicate_paths_and_findings_are_rejected(self):
        path = self.scan_run.path_result.paths[0]
        with self.assertRaisesRegex(SchemaValidationError, "duplicate IDs"):
            self.engine.score_paths(self.scan_run.graph, [path, path])
        finding = self.scan_run.rule_result.findings[0]
        with self.assertRaisesRegex(SchemaValidationError, "finding IDs"):
            self.engine.score_paths(self.scan_run.graph, [path], [finding, finding])

    def test_path_must_reference_the_scored_graph(self):
        payload = self.scan_run.path_result.paths[0].to_dict()
        payload["evidence"] = dict(payload["evidence"], graph_id="graph-other")
        path = AttackPathResult.from_dict(payload)
        with self.assertRaisesRegex(SchemaValidationError, "does not match graph"):
            self.engine.score_path(self.scan_run.graph, path)

    def test_invalid_model_version_is_rejected_when_assessment_is_created(self):
        engine = RiskScoringEngine(model_version="not-semver")
        with self.assertRaisesRegex(SchemaValidationError, "semantic version"):
            engine.score_path(self.scan_run.graph, self.scan_run.path_result.paths[0])

    def test_risk_stage_has_no_aws_dependency_or_additional_calls(self):
        calls_before = list(self.session.call_log)
        self.engine.score_paths(
            self.scan_run.graph,
            self.scan_run.path_result.paths,
            self.scan_run.rule_result.findings,
        )
        self.assertEqual(self.session.call_log, calls_before)
        source = inspect.getsource(
            __import__("core.risk_score", fromlist=["RiskScoringEngine"])
        ).lower()
        self.assertNotIn("boto3", source)
        self.assertNotIn("botocore", source)


if __name__ == "__main__":
    unittest.main()
