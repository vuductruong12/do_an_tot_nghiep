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
from core.remediation_engine import RemediationEngine
from core.risk_schema import RemediationProposal, RiskAssessment
from core.risk_score import RiskScoringEngine
from core.schemas import SchemaValidationError
from tests.fixture_aws import FixtureSession
from tests.test_m05_integration import combined_fixture, context
from tests.test_m06_integration import detection_finding
from tests.test_m06_path_engine_ap003 import build_ap003_case, ap003_template
from tests.test_m06_path_engine_ap004 import build_ap004_case
from tests.test_m06_path_engine_ap005 import build_ap005_case, ap005_template


PROJECT_ROOT = Path(__file__).resolve().parents[1]
M06_FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "m06"


def load_fixture(name: str):
    with (M06_FIXTURES / name).open("r", encoding="utf-8") as handle:
        return json.load(handle)


class M07RemediationEngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.session = FixtureSession(combined_fixture("misconfigured"))
        cls.scan_run = CollectionRulePipeline(cls.session, context()).evaluate()
        cls.risks = RiskScoringEngine().score_paths(
            cls.scan_run.graph,
            cls.scan_run.path_result.paths,
            cls.scan_run.rule_result.findings,
        )
        cls.engine = RemediationEngine()

    def full_result(self):
        return self.engine.propose(
            self.scan_run.graph,
            self.scan_run.path_result.paths,
            self.scan_run.rule_result.findings,
            self.risks.assessments,
        )

    def test_full_fixture_produces_ranked_path_and_detection_proposals(self):
        result = self.full_result()
        self.assertEqual(len(result.proposals), 4)
        self.assertEqual([item.priority for item in result.proposals], [1, 2, 3, 4])
        self.assertEqual(
            [item.action_type.value for item in result.proposals],
            [
                "REMOVE_PUBLIC_RESOURCE_ACCESS",
                "RESTRICT_NETWORK_INGRESS",
                "ENABLE_DETECTION_CONTROL",
                "ENABLE_DETECTION_CONTROL",
            ],
        )
        self.assertEqual(result.summary()["path_breaking_proposal_count"], 2)
        self.assertEqual(result.summary()["detection_improvement_proposal_count"], 2)

    def test_public_s3_uses_effective_access_removal_not_bpa_only(self):
        proposal = next(
            item for item in self.full_result().proposals
            if item.action_type.value == "REMOVE_PUBLIC_RESOURCE_ACCESS"
        )
        self.assertTrue(proposal.breaks_path)
        self.assertNotEqual(proposal.action_type.value, "ENABLE_S3_PUBLIC_ACCESS_BLOCK")
        self.assertIn("policy or ACL", proposal.description)
        self.assertEqual(len(proposal.target_edge_ids), 1)

    def test_detection_controls_improve_visibility_without_claiming_path_break(self):
        result = self.full_result()
        detections = [item for item in result.proposals if item.improves_detection]
        self.assertEqual(len(detections), 2)
        for item in detections:
            self.assertEqual(item.action_type.value, "ENABLE_DETECTION_CONTROL")
            self.assertFalse(item.breaks_path)
            self.assertEqual(item.operational_impact.value, "LOW")
            self.assertEqual(item.target_edge_ids, [])
            self.assertEqual(len(item.path_ids), 2)
            self.assertIn("traversal is unchanged", item.verification_steps[-1])

    def test_duplicate_cloudtrail_findings_become_one_scope_proposal(self):
        template = self.scan_run.path_result.templates[0]
        path = PathEngine().find_paths(self.scan_run.graph, template)[0]
        account = path.account_ids[0]
        first = detection_finding(
            account, "ap-southeast-1", service="CloudTrail", rule_id="CT_REMED_A"
        )
        second = detection_finding(
            account, "us-east-1", service="CloudTrail", rule_id="CT_REMED_B"
        )
        analyzed = PathAnalysisPipeline(templates=[template]).analyze(
            self.scan_run.graph, [first, second]
        )
        result = self.engine.propose(
            self.scan_run.graph, analyzed.paths, [first, second]
        )
        detection = [item for item in result.proposals if item.improves_detection]
        self.assertEqual(len(detection), 1)
        self.assertEqual(detection[0].target_finding_ids, sorted([first.id, second.id]))

    def test_shared_edge_aggregates_paths_and_ranks_highest(self):
        graph, _, findings = build_ap004_case(load_fixture("ap004_positive.json"))
        paths = PathAnalysisPipeline().analyze(graph, findings).paths
        risks = RiskScoringEngine().score_paths(graph, paths, findings)
        result = self.engine.propose(graph, paths, findings, risks.assessments)
        first = result.proposals[0]
        first_rank = result.ranking[0]
        self.assertEqual(first.action_type.value, "RESTRICT_NETWORK_INGRESS")
        self.assertEqual(len(first.path_ids), 2)
        self.assertEqual(first_rank.estimated_paths_broken, 2)
        self.assertTrue(first_rank.direct_entry_control)
        self.assertEqual(first_rank.aggregate_risk_score, 145)

    def test_ap003_maps_structural_and_permission_edges(self):
        graph, _ = build_ap003_case(load_fixture("ap003_positive.json"))
        path = PathEngine().find_paths(graph, ap003_template())[0]
        result = self.engine.propose(graph, [path])
        actions = [item.action_type.value for item in result.proposals]
        self.assertEqual(actions.count("DETACH_WORKLOAD_IDENTITY"), 2)
        self.assertEqual(actions.count("REMOVE_IAM_CAPABILITY"), 1)
        self.assertTrue(all(item.breaks_path for item in result.proposals))

    def test_ap004_includes_imdsv2_control(self):
        graph, _, findings = build_ap004_case(load_fixture("ap004_positive.json"))
        paths = PathAnalysisPipeline().analyze(graph, findings).paths
        result = self.engine.propose(graph, paths, findings)
        imds = next(
            item for item in result.proposals
            if item.action_type.value == "REQUIRE_IMDSV2"
        )
        self.assertTrue(imds.breaks_path)
        self.assertEqual(imds.operational_impact.value, "LOW")
        self.assertEqual(len(imds.path_ids), 1)

    def test_ap005_maps_cross_account_edge_to_iam_control(self):
        graph, *_ = build_ap005_case(load_fixture("ap005_positive.json"))
        path = PathEngine().find_paths(graph, ap005_template())[0]
        result = self.engine.propose(graph, [path])
        iam = [
            item for item in result.proposals
            if item.action_type.value == "REMOVE_IAM_CAPABILITY"
        ]
        self.assertEqual(len(iam), 2)
        self.assertTrue(any("cross-account" in item.title.lower() for item in iam))
        self.assertTrue(all(item.breaks_path for item in iam))

    def test_missing_detection_detail_creates_manual_review_not_fake_fix(self):
        payload = self.scan_run.path_result.paths[0].to_dict()
        payload["detection_context"] = ["finding-not-loaded"]
        path = AttackPathResult.from_dict(payload)
        result = self.engine.propose(self.scan_run.graph, [path])
        review = next(
            item for item in result.proposals
            if "finding-not-loaded" in item.target_finding_ids
        )
        self.assertEqual(review.action_type.value, "MANUAL_REVIEW")
        self.assertFalse(review.breaks_path)
        self.assertFalse(review.improves_detection)
        self.assertEqual(review.operational_impact.value, "UNKNOWN")

    def test_every_proposal_round_trips_and_has_verification(self):
        for proposal in self.full_result().proposals:
            with self.subTest(proposal=proposal.id):
                self.assertEqual(
                    RemediationProposal.from_dict(proposal.to_dict()).to_dict(),
                    proposal.to_dict(),
                )
                self.assertGreaterEqual(len(proposal.verification_steps), 2)
                self.assertTrue(proposal.target_edge_ids or proposal.target_finding_ids)

    def test_ranking_uses_supplied_risk_scores(self):
        result = self.full_result()
        by_action = {
            proposal.action_type.value: ranking
            for proposal, ranking in zip(result.proposals, result.ranking)
            if proposal.breaks_path
        }
        self.assertEqual(by_action["REMOVE_PUBLIC_RESOURCE_ACCESS"].aggregate_risk_score, 86)
        self.assertEqual(by_action["RESTRICT_NETWORK_INGRESS"].aggregate_risk_score, 84)

    def test_repeated_generation_is_deterministic_except_created_time(self):
        first = self.full_result().to_dict()
        second = self.full_result().to_dict()
        for payload in (first, second):
            for proposal in payload["proposals"]:
                proposal.pop("created_at")
        self.assertEqual(first, second)

    def test_engine_does_not_mutate_graph_paths_findings_or_risks(self):
        graph_before = copy.deepcopy(self.scan_run.graph.to_dict())
        paths_before = [copy.deepcopy(item.to_dict()) for item in self.scan_run.path_result.paths]
        findings_before = [
            copy.deepcopy(item.to_dict() if hasattr(item, "to_dict") else item)
            for item in self.scan_run.rule_result.findings
        ]
        risks_before = [copy.deepcopy(item.to_dict()) for item in self.risks.assessments]
        self.full_result()
        self.assertEqual(self.scan_run.graph.to_dict(), graph_before)
        self.assertEqual(
            [item.to_dict() for item in self.scan_run.path_result.paths], paths_before
        )
        self.assertEqual(
            [item.to_dict() if hasattr(item, "to_dict") else item for item in self.scan_run.rule_result.findings],
            findings_before,
        )
        self.assertEqual([item.to_dict() for item in self.risks.assessments], risks_before)

    def test_empty_path_set_returns_empty_result(self):
        result = self.engine.propose(self.scan_run.graph, [])
        self.assertEqual(result.proposals, ())
        self.assertEqual(result.ranking, ())
        self.assertEqual(result.summary()["proposal_count"], 0)

    def test_invalid_duplicate_and_cross_graph_inputs_are_rejected(self):
        path = self.scan_run.path_result.paths[0]
        with self.assertRaisesRegex(SchemaValidationError, "duplicate IDs"):
            self.engine.propose(self.scan_run.graph, [path, path])
        finding = self.scan_run.rule_result.findings[0]
        with self.assertRaisesRegex(SchemaValidationError, "duplicate IDs"):
            self.engine.propose(self.scan_run.graph, [path], [finding, finding])
        payload = path.to_dict()
        payload["evidence"] = dict(payload["evidence"], graph_id="graph-other")
        mismatched = AttackPathResult.from_dict(payload)
        with self.assertRaisesRegex(SchemaValidationError, "does not match graph"):
            self.engine.propose(self.scan_run.graph, [mismatched])

    def test_risk_for_path_outside_input_is_rejected(self):
        source = self.risks.assessments[0]
        outside = RiskAssessment(
            path_id="attack-path-outside",
            scoring_model_version=source.scoring_model_version,
            score=source.score,
            severity=source.severity,
            components=dict(source.components),
            rationale=list(source.rationale),
        )
        with self.assertRaisesRegex(SchemaValidationError, "outside input"):
            self.engine.propose(
                self.scan_run.graph,
                self.scan_run.path_result.paths,
                risks=[outside],
            )

    def test_remediation_stage_has_no_aws_dependency_or_calls(self):
        calls_before = list(self.session.call_log)
        self.full_result()
        self.assertEqual(self.session.call_log, calls_before)
        source = inspect.getsource(
            __import__("core.remediation_engine", fromlist=["RemediationEngine"])
        ).lower()
        self.assertNotIn("boto3", source)
        self.assertNotIn("botocore", source)


if __name__ == "__main__":
    unittest.main()
