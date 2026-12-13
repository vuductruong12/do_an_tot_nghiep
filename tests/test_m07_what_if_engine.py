from __future__ import annotations

import copy
import inspect
import json
import unittest
from pathlib import Path

from core.graph_schema import GraphDocument
from core.pipeline import CollectionRulePipeline
from core.remediation_engine import RemediationEngine
from core.risk_schema import RemediationProposal
from core.risk_score import RiskScoringEngine
from core.schemas import Finding, SchemaValidationError
from core.simulation_schema import SimulationOperation, SimulationPatch
from core.what_if_engine import WhatIfEngine
from tests.fixture_aws import FixtureSession
from tests.test_m05_integration import combined_fixture, context
from tests.test_m06_path_engine_ap004 import build_ap004_case
from tests.test_m06_path_engine_ap005 import build_ap005_case, ap005_template
from core.path_engine import PathEngine


PROJECT_ROOT = Path(__file__).resolve().parents[1]
M06_FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "m06"


def load_fixture(name: str):
    with (M06_FIXTURES / name).open("r", encoding="utf-8") as handle:
        return json.load(handle)


def make_patch(graph, kind, *, node_ids=(), edge_ids=(), assumptions=()):
    operation = SimulationOperation(
        operation_type=kind,
        target_node_ids=list(node_ids),
        target_edge_ids=list(edge_ids),
        assumptions=list(assumptions),
    )
    return SimulationPatch(
        base_graph_id=graph.graph_id,
        operations=[operation],
        assumptions=["Approved hypothetical change only."],
    )


class M07WhatIfEngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.session = FixtureSession(combined_fixture("misconfigured"))
        cls.scan_run = CollectionRulePipeline(cls.session, context()).evaluate()
        cls.engine = WhatIfEngine()

    def path(self, rule_id):
        return next(
            item for item in self.scan_run.path_result.paths
            if item.path_rule_id == rule_id
        )

    def detection_target(self, service):
        findings = [
            item if isinstance(item, Finding) else Finding.from_dict(item)
            for item in self.scan_run.rule_result.findings
        ]
        finding = next(item for item in findings if item.service.upper() == service)
        edge = next(
            item for item in self.scan_run.graph.edges
            if item.edge_type == "HAS_DETECTION_GAP" and finding.id in item.finding_ids
        )
        return edge.source_id, finding.id

    def test_restrict_network_removes_ap001_and_linked_finding(self):
        path = self.path("AP-001")
        patch = make_patch(
            self.scan_run.graph,
            "RESTRICT_NETWORK_INGRESS",
            edge_ids=[path.path_edge_ids[0]],
        )
        result = self.engine.simulate(
            self.scan_run.graph, self.scan_run.rule_result.findings, patch
        )
        summary = result.summary()
        self.assertEqual(summary["result_type"], "SIMULATED")
        self.assertEqual(summary["removed_path_ids"], [path.id])
        self.assertEqual(summary["simulated_path_count"], 1)
        self.assertEqual(summary["aggregate_risk_delta"], -84)
        self.assertIn(
            "finding-abbe4f4754d20676c6c45f65",
            summary["removed_finding_ids"],
        )

    def test_generic_remove_edge_cuts_path_without_inventing_finding_change(self):
        path = self.path("AP-002")
        patch = make_patch(
            self.scan_run.graph, "REMOVE_EDGE", edge_ids=[path.path_edge_ids[0]]
        )
        result = self.engine.simulate(
            self.scan_run.graph, self.scan_run.rule_result.findings, patch
        )
        self.assertIn(path.id, result.summary()["removed_path_ids"])
        self.assertEqual(result.operation_effects[0].removed_finding_ids, ())
        self.assertEqual(
            len(result.simulated_findings), len(self.scan_run.rule_result.findings)
        )

    def test_remove_iam_capability_cuts_cross_account_ap005(self):
        graph, *_ = build_ap005_case(load_fixture("ap005_positive.json"))
        path = PathEngine().find_paths(graph, ap005_template())[0]
        patch = make_patch(
            graph, "REMOVE_IAM_CAPABILITY", edge_ids=[path.path_edge_ids[0]]
        )
        result = self.engine.simulate(graph, [], patch)
        self.assertEqual(result.base_paths.summary()["by_rule_id"]["AP-005"], 1)
        self.assertEqual(result.simulated_paths.summary()["by_rule_id"]["AP-005"], 0)
        self.assertEqual(result.summary()["removed_path_ids"], [path.id])

    def test_enable_full_s3_bpa_removes_public_path_and_findings(self):
        bucket = next(
            item for item in self.scan_run.graph.nodes
            if item.node_type == "S3Bucket" and item.resource_id == "public-data"
        )
        patch = make_patch(
            self.scan_run.graph,
            "ENABLE_S3_PUBLIC_ACCESS_BLOCK",
            node_ids=[bucket.id],
        )
        result = self.engine.simulate(
            self.scan_run.graph, self.scan_run.rule_result.findings, patch
        )
        self.assertIn(self.path("AP-002").id, result.summary()["removed_path_ids"])
        simulated_bucket = next(
            item for item in result.simulated_graph.nodes if item.id == bucket.id
        )
        self.assertEqual(
            simulated_bucket.properties["public_access_block"],
            {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
        removed_rules = {
            (item if isinstance(item, Finding) else Finding.from_dict(item)).rule_id
            for item in self.scan_run.rule_result.findings
            if (item if isinstance(item, Finding) else Finding.from_dict(item)).id
            in result.summary()["removed_finding_ids"]
        }
        self.assertIn("S3_PUBLIC_READ", removed_rules)
        self.assertIn("S3_BLOCK_PUBLIC_ACCESS_INCOMPLETE", removed_rules)

    def test_require_imdsv2_removes_only_ap004_condition_path(self):
        graph, _, findings = build_ap004_case(load_fixture("ap004_positive.json"))
        instance = next(item for item in graph.nodes if item.node_type == "EC2Instance")
        patch = make_patch(graph, "REQUIRE_IMDSV2", node_ids=[instance.id])
        result = self.engine.simulate(graph, findings, patch)
        self.assertEqual(
            [item.path_rule_id for item in result.base_paths.paths],
            ["AP-001", "AP-003", "AP-004"],
        )
        self.assertEqual(
            [item.path_rule_id for item in result.simulated_paths.paths],
            ["AP-001", "AP-003"],
        )
        simulated_instance = next(
            item for item in result.simulated_graph.nodes if item.id == instance.id
        )
        self.assertEqual(
            simulated_instance.properties["metadata_options"]["HttpTokens"],
            "required",
        )

    def test_detection_control_keeps_paths_and_reduces_risk_only(self):
        node_id, finding_id = self.detection_target("CLOUDTRAIL")
        patch = make_patch(
            self.scan_run.graph,
            "ENABLE_DETECTION_CONTROL",
            node_ids=[node_id],
        )
        result = self.engine.simulate(
            self.scan_run.graph, self.scan_run.rule_result.findings, patch
        )
        summary = result.summary()
        self.assertEqual(summary["removed_path_ids"], [])
        self.assertEqual(summary["added_path_ids"], [])
        self.assertEqual(summary["base_path_count"], summary["simulated_path_count"])
        self.assertEqual(summary["risk_delta"], -6)
        self.assertEqual(summary["aggregate_risk_delta"], -12)
        self.assertIn(finding_id, summary["removed_finding_ids"])
        before = {item.id: item for item in result.base_paths.paths}
        after = {item.id: item for item in result.simulated_paths.paths}
        self.assertEqual(set(before), set(after))
        self.assertTrue(all(finding_id in item.detection_context for item in before.values()))
        self.assertTrue(all(finding_id not in item.detection_context for item in after.values()))

    def test_enabling_both_detection_controls_keeps_paths_and_removes_gap_score(self):
        cloudtrail_node, _ = self.detection_target("CLOUDTRAIL")
        guardduty_node, _ = self.detection_target("GUARDDUTY")
        operations = [
            SimulationOperation("ENABLE_DETECTION_CONTROL", [cloudtrail_node], []),
            SimulationOperation("ENABLE_DETECTION_CONTROL", [guardduty_node], []),
        ]
        patch = SimulationPatch(self.scan_run.graph.graph_id, operations)
        result = self.engine.simulate(
            self.scan_run.graph, self.scan_run.rule_result.findings, patch
        )
        self.assertEqual(result.summary()["removed_path_ids"], [])
        self.assertEqual(result.summary()["risk_after"], 76)
        self.assertTrue(all(
            item.components["detection_gap"] == 0
            for item in result.simulated_risks.assessments
        ))

    def test_shared_network_edge_removes_ap001_and_ap004_but_not_ap003(self):
        graph, _, findings = build_ap004_case(load_fixture("ap004_positive.json"))
        base = self.engine.path_pipeline.analyze(graph, findings)
        ap001 = next(item for item in base.paths if item.path_rule_id == "AP-001")
        patch = make_patch(
            graph,
            "RESTRICT_NETWORK_INGRESS",
            edge_ids=[ap001.path_edge_ids[0]],
        )
        result = self.engine.simulate(graph, findings, patch)
        self.assertEqual(
            [item.path_rule_id for item in result.simulated_paths.paths], ["AP-003"]
        )
        self.assertEqual(len(result.summary()["removed_path_ids"]), 2)

    def test_patch_and_result_are_order_independent_and_stable(self):
        ap001 = self.path("AP-001")
        ap002 = self.path("AP-002")
        first_ops = [
            SimulationOperation("RESTRICT_NETWORK_INGRESS", [], [ap001.path_edge_ids[0]]),
            SimulationOperation("REMOVE_EDGE", [], [ap002.path_edge_ids[0]]),
        ]
        first_patch = SimulationPatch(self.scan_run.graph.graph_id, first_ops)
        second_patch = SimulationPatch(self.scan_run.graph.graph_id, list(reversed(first_ops)))
        first = self.engine.simulate(
            self.scan_run.graph, self.scan_run.rule_result.findings, first_patch
        )
        second = self.engine.simulate(
            self.scan_run.graph, self.scan_run.rule_result.findings, second_patch
        )
        self.assertEqual(first_patch.id, second_patch.id)
        self.assertEqual(first.id, second.id)
        self.assertEqual(first.summary(), second.summary())
        self.assertEqual(
            first.simulated_graph.to_dict(), second.simulated_graph.to_dict()
        )

    def test_public_access_proposal_translates_to_patch_and_cuts_ap002(self):
        risks = RiskScoringEngine().score_paths(
            self.scan_run.graph,
            self.scan_run.path_result.paths,
            self.scan_run.rule_result.findings,
        )
        remediation = RemediationEngine().propose(
            self.scan_run.graph,
            self.scan_run.path_result.paths,
            self.scan_run.rule_result.findings,
            risks.assessments,
        )
        proposal = next(
            item for item in remediation.proposals
            if item.action_type.value == "REMOVE_PUBLIC_RESOURCE_ACCESS"
        )
        patch = self.engine.patch_from_proposals(self.scan_run.graph, [proposal])
        self.assertEqual(patch.operations[0].operation_type.value, "REMOVE_EDGE")
        result = self.engine.simulate(
            self.scan_run.graph, self.scan_run.rule_result.findings, patch
        )
        self.assertIn(self.path("AP-002").id, result.summary()["removed_path_ids"])

    def test_pipeline_can_defer_and_run_a_user_selected_proposal(self):
        session = FixtureSession(combined_fixture("misconfigured"))
        run = CollectionRulePipeline(session, context()).evaluate(auto_what_if=False)
        calls_after_analysis = list(session.call_log)
        self.assertIsNone(run.what_if_result)

        proposal = next(
            item for item in run.simulatable_remediations
            if item.action_type.value == "REMOVE_PUBLIC_RESOURCE_ACCESS"
        )
        result = run.simulate_what_if(proposal.id, selected_by_user=True)
        ap002 = next(
            item for item in run.path_result.paths if item.path_rule_id == "AP-002"
        )

        self.assertIs(result, run.what_if_result)
        self.assertIn(ap002.id, result.summary()["removed_path_ids"])
        self.assertEqual(result.summary()["operation_types"], ["REMOVE_EDGE"])
        self.assertEqual(
            result.summary()["selected_proposal_actions"],
            ["REMOVE_PUBLIC_RESOURCE_ACCESS"],
        )
        self.assertEqual(result.summary()["selected_proposal_ids"], [proposal.id])
        self.assertIn(
            "User selected a remediation proposal for What-if simulation.",
            result.assumptions,
        )
        self.assertEqual(session.call_log, calls_after_analysis)

    def test_detection_proposal_translates_to_node_operation_and_only_lowers_risk(self):
        risks = RiskScoringEngine().score_paths(
            self.scan_run.graph,
            self.scan_run.path_result.paths,
            self.scan_run.rule_result.findings,
        )
        remediation = RemediationEngine().propose(
            self.scan_run.graph,
            self.scan_run.path_result.paths,
            self.scan_run.rule_result.findings,
            risks.assessments,
        )
        proposal = next(item for item in remediation.proposals if item.improves_detection)
        patch = self.engine.patch_from_proposals(self.scan_run.graph, [proposal])
        self.assertEqual(
            patch.operations[0].operation_type.value, "ENABLE_DETECTION_CONTROL"
        )
        self.assertEqual(len(patch.operations[0].target_node_ids), 1)
        result = self.engine.simulate(
            self.scan_run.graph, self.scan_run.rule_result.findings, patch
        )
        self.assertEqual(result.summary()["removed_path_ids"], [])
        self.assertLess(result.aggregate_risk_after, result.aggregate_risk_before)

    def test_manual_review_proposal_cannot_be_translated_to_simulation(self):
        proposal = RemediationProposal(
            proposal_version="1.0.0",
            action_type="MANUAL_REVIEW",
            title="Review unknown edge",
            description="A human must select the control.",
            path_ids=[self.path("AP-001").id],
            target_edge_ids=[self.path("AP-001").path_edge_ids[0]],
            target_finding_ids=[],
            breaks_path=False,
            improves_detection=False,
            operational_impact="UNKNOWN",
            priority=1,
            verification_steps=["Review the edge.", "Record the selected control."],
        )
        with self.assertRaisesRegex(SchemaValidationError, "cannot be simulated"):
            self.engine.patch_from_proposals(self.scan_run.graph, [proposal])

    def test_simulation_does_not_mutate_any_input(self):
        graph_before = copy.deepcopy(self.scan_run.graph.to_dict())
        findings_before = copy.deepcopy(self.scan_run.findings)
        path = self.path("AP-001")
        patch = make_patch(
            self.scan_run.graph,
            "RESTRICT_NETWORK_INGRESS",
            edge_ids=[path.path_edge_ids[0]],
        )
        patch_before = copy.deepcopy(patch.to_dict())
        self.engine.simulate(
            self.scan_run.graph, self.scan_run.rule_result.findings, patch
        )
        self.assertEqual(self.scan_run.graph.to_dict(), graph_before)
        self.assertEqual(self.scan_run.findings, findings_before)
        self.assertEqual(patch.to_dict(), patch_before)

    def test_output_is_json_serializable_and_graph_round_trips(self):
        path = self.path("AP-001")
        result = self.engine.simulate(
            self.scan_run.graph,
            self.scan_run.rule_result.findings,
            make_patch(
                self.scan_run.graph,
                "RESTRICT_NETWORK_INGRESS",
                edge_ids=[path.path_edge_ids[0]],
            ),
        )
        json.dumps(result.to_dict(), ensure_ascii=False)
        self.assertEqual(
            GraphDocument.from_dict(result.simulated_graph.to_dict()).to_dict(),
            result.simulated_graph.to_dict(),
        )
        self.assertTrue(any("not an observed AWS" in item for item in result.assumptions))

    def test_wrong_base_graph_missing_targets_and_mixed_target_kinds_are_rejected(self):
        path = self.path("AP-001")
        operation = SimulationOperation("REMOVE_EDGE", [], [path.path_edge_ids[0]])
        wrong = SimulationPatch("graph-wrong", [operation])
        with self.assertRaisesRegex(SchemaValidationError, "does not match graph"):
            self.engine.simulate(
                self.scan_run.graph, self.scan_run.rule_result.findings, wrong
            )
        missing = make_patch(
            self.scan_run.graph, "REMOVE_EDGE", edge_ids=["graph-edge-missing"]
        )
        with self.assertRaisesRegex(SchemaValidationError, "missing edges"):
            self.engine.simulate(
                self.scan_run.graph, self.scan_run.rule_result.findings, missing
            )
        bucket = next(item for item in self.scan_run.graph.nodes if item.node_type == "S3Bucket")
        mixed_operation = SimulationOperation(
            "REMOVE_EDGE", [bucket.id], [path.path_edge_ids[0]]
        )
        mixed = SimulationPatch(self.scan_run.graph.graph_id, [mixed_operation])
        with self.assertRaisesRegex(SchemaValidationError, "cannot include target_node_ids"):
            self.engine.simulate(
                self.scan_run.graph, self.scan_run.rule_result.findings, mixed
            )

    def test_incompatible_edge_and_node_types_are_rejected(self):
        ap001 = self.path("AP-001")
        iam_on_network = make_patch(
            self.scan_run.graph,
            "REMOVE_IAM_CAPABILITY",
            edge_ids=[ap001.path_edge_ids[0]],
        )
        with self.assertRaisesRegex(SchemaValidationError, "IAM permission edges"):
            self.engine.simulate(
                self.scan_run.graph, self.scan_run.rule_result.findings, iam_on_network
            )
        bucket = next(item for item in self.scan_run.graph.nodes if item.node_type == "S3Bucket")
        imds_on_bucket = make_patch(
            self.scan_run.graph, "REQUIRE_IMDSV2", node_ids=[bucket.id]
        )
        with self.assertRaisesRegex(SchemaValidationError, "incompatible target nodes"):
            self.engine.simulate(
                self.scan_run.graph, self.scan_run.rule_result.findings, imds_on_bucket
            )

    def test_no_effect_operation_is_rejected(self):
        normal_run = CollectionRulePipeline(
            FixtureSession(combined_fixture("normal")), context()
        ).evaluate()
        bucket = next(item for item in normal_run.graph.nodes if item.node_type == "S3Bucket")
        patch = make_patch(
            normal_run.graph,
            "ENABLE_S3_PUBLIC_ACCESS_BLOCK",
            node_ids=[bucket.id],
        )
        with self.assertRaisesRegex(SchemaValidationError, "no modeled effect"):
            self.engine.simulate(
                normal_run.graph, normal_run.rule_result.findings, patch
            )

    def test_duplicate_findings_are_rejected(self):
        path = self.path("AP-001")
        finding = self.scan_run.rule_result.findings[0]
        patch = make_patch(
            self.scan_run.graph, "REMOVE_EDGE", edge_ids=[path.path_edge_ids[0]]
        )
        with self.assertRaisesRegex(SchemaValidationError, "duplicate IDs"):
            self.engine.simulate(self.scan_run.graph, [finding, finding], patch)

    def test_what_if_stage_has_no_aws_dependency_or_additional_calls(self):
        calls_before = list(self.session.call_log)
        path = self.path("AP-001")
        self.engine.simulate(
            self.scan_run.graph,
            self.scan_run.rule_result.findings,
            make_patch(
                self.scan_run.graph,
                "RESTRICT_NETWORK_INGRESS",
                edge_ids=[path.path_edge_ids[0]],
            ),
        )
        self.assertEqual(self.session.call_log, calls_before)
        source = inspect.getsource(
            __import__("core.what_if_engine", fromlist=["WhatIfEngine"])
        ).lower()
        self.assertNotIn("boto3", source)
        self.assertNotIn("botocore", source)


if __name__ == "__main__":
    unittest.main()
