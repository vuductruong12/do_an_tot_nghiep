import copy
import json
import unittest
from pathlib import Path

from core.graph_builder import GraphBuilder
from core.graph_schema import Capability
from core.inventory import CollectorResult, InventorySnapshot
from core.path_engine import PathEngine
from core.path_schema import AttackPathResult, load_path_templates
from core.pipeline import CollectionRulePipeline
from core.runtime import ScanContext
from core.schemas import Relationship, Resource
from tests.fixture_aws import FixtureSession
from tests.m06_graph_fixture import load_json


PROJECT_ROOT = Path(__file__).resolve().parents[1]
M03_FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "m03"
M06_FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "m06"
CATALOG = PROJECT_ROOT / "rules" / "attack_path_rules.json"
NOW = "2026-09-06T08:00:00Z"


def ap003_template():
    return next(item for item in load_path_templates(CATALOG) if item.path_rule_id == "AP-003")


def build_ap003_case(base, override=None):
    values = copy.deepcopy(base)
    override = override or {}
    if "relationships" in override:
        values["relationships"] = copy.deepcopy(override["relationships"])
    if "bucket_tags" in override:
        values["bucket_tags"] = copy.deepcopy(override["bucket_tags"])
    if "capability_resource_patterns" in override:
        values["capability"]["resource_patterns"] = list(
            override["capability_resource_patterns"]
        )
    account = values["account_id"]
    region = values["region"]
    context = ScanContext.offline(region)
    context.account_id = account
    context.session_id = "snapshot-m06-ap003"

    resources = {
        "instance": Resource(
            resource_type="EC2Instance",
            resource_id=values["instance_id"],
            resource_arn=f"arn:aws:ec2:{region}:{account}:instance/{values['instance_id']}",
            account_id=account,
            region=region,
            name=values["instance_id"],
            properties={"state": "running"},
            observed_at=NOW,
        ),
        "profile": Resource(
            resource_type="IAMInstanceProfile",
            resource_id=values["instance_profile_name"],
            resource_arn=f"arn:aws:iam::{account}:instance-profile/{values['instance_profile_name']}",
            account_id=account,
            region=region,
            name=values["instance_profile_name"],
            observed_at=NOW,
        ),
        "role": Resource(
            resource_type="IAMRole",
            resource_id=values["role_name"],
            resource_arn=f"arn:aws:iam::{account}:role/{values['role_name']}",
            account_id=account,
            region=region,
            name=values["role_name"],
            observed_at=NOW,
        ),
        "bucket": Resource(
            resource_type="S3Bucket",
            resource_id=values["bucket_name"],
            resource_arn=f"arn:aws:s3:::{values['bucket_name']}",
            account_id=account,
            region=region,
            name=values["bucket_name"],
            tags=values["bucket_tags"],
            observed_at=NOW,
        ),
    }
    relationships = [
        Relationship(
            source_id=resources[item["source"]].id,
            target_id=resources[item["target"]].id,
            relationship_type=item["type"],
            account_id=account,
            region=region,
            evidence={"source": "ap003-fixture"},
            observed_at=NOW,
        )
        for item in values["relationships"]
    ]
    snapshot = InventorySnapshot(
        context,
        [CollectorResult(
            collector="fixture",
            resources=list(resources.values()),
            relationships=relationships,
            attempted_operations=1,
            successful_operations=1,
        )],
        observed_at=NOW,
    )
    spec = values["capability"]
    capability = Capability(
        principal_id=resources["role"].id,
        service="s3",
        actions=spec["actions"],
        access=spec["access"],
        resource_patterns=spec["resource_patterns"],
        source_policy_ids=spec["source_policy_ids"],
        confidence=spec["confidence"],
        assumptions=spec["assumptions"],
        source_snapshot_ids=[context.session_id],
        observed_at=NOW,
    )
    graph = GraphBuilder().build(snapshot, capabilities=[capability])
    return graph, capability


def combined_fixture(scenario):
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


class M06PathEngineAP003Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.positive = load_json(M06_FIXTURES / "ap003_positive.json")
        cls.negative = load_json(M06_FIXTURES / "ap003_negative.json")["cases"]
        cls.template = ap003_template()

    def test_complete_role_chain_to_sensitive_bucket_produces_ap003(self):
        graph, _ = build_ap003_case(self.positive)
        paths = PathEngine().find_paths(graph, self.template)
        self.assertEqual(len(paths), 1)
        path = paths[0]
        node_index = {item.id: item for item in graph.nodes}
        edge_index = {item.id: item for item in graph.edges}
        self.assertEqual(path.path_rule_id, "AP-003")
        self.assertEqual(
            [node_index[item].node_type for item in path.path_node_ids],
            ["EC2Instance", "IAMInstanceProfile", "IAMRole", "S3Bucket"],
        )
        self.assertEqual(
            [edge_index[item].edge_type for item in path.path_edge_ids],
            ["USES_INSTANCE_PROFILE", "HAS_ROLE", "CAN_READ"],
        )

    def test_path_is_potential_and_keeps_workload_assumption(self):
        graph, _ = build_ap003_case(self.positive)
        path = PathEngine().find_paths(graph, self.template)[0]
        self.assertEqual(path.status.value, "POTENTIAL")
        self.assertIn("workload_compromised", path.assumptions)
        self.assertIn(
            "Effective permission is derived from collected identity policies.",
            path.assumptions,
        )
        self.assertEqual(path.confidence.value, "MEDIUM")

    def test_permission_step_preserves_capability_and_policy_provenance(self):
        graph, capability = build_ap003_case(self.positive)
        path = PathEngine().find_paths(graph, self.template)[0]
        permission_step = path.evidence["steps"][-1]
        self.assertEqual(permission_step["capability_ids"], [capability.id])
        self.assertEqual(permission_step["edge_type"], "CAN_READ")
        self.assertIn("policy-workload-read", str(permission_step["evidence"]))
        self.assertEqual(path.contributing_findings, [])

    def test_structural_edges_are_used_only_when_named_by_template(self):
        graph, _ = build_ap003_case(self.positive)
        structural = [item for item in graph.edges if item.edge_class.value == "STRUCTURAL"]
        self.assertEqual({item.edge_type for item in structural}, {"USES_INSTANCE_PROFILE", "HAS_ROLE"})
        self.assertTrue(all(not item.traversal_allowed for item in structural))
        self.assertEqual(len(PathEngine().find_paths(graph, self.template)), 1)

    def test_all_negative_fixtures_produce_no_ap003(self):
        engine = PathEngine()
        for name, override in self.negative.items():
            with self.subTest(name=name):
                graph, _ = build_ap003_case(self.positive, override)
                self.assertEqual(
                    len(engine.find_paths(graph, self.template)),
                    override["expected_path_count"],
                )

    def test_wrong_target_arn_creates_no_permission_edge(self):
        override = self.negative["permission_targets_different_bucket"]
        graph, _ = build_ap003_case(self.positive, override)
        self.assertNotIn("CAN_READ", {item.edge_type for item in graph.edges})
        self.assertEqual(PathEngine().find_paths(graph, self.template), [])

    def test_non_sensitive_bucket_is_rejected_by_target_filter(self):
        override = self.negative["target_bucket_not_sensitive"]
        graph, _ = build_ap003_case(self.positive, override)
        self.assertIn("CAN_READ", {item.edge_type for item in graph.edges})
        self.assertEqual(PathEngine().find_paths(graph, self.template), [])

    def test_has_role_edge_alone_is_not_sufficient(self):
        override = self.negative["direct_has_role_without_instance_profile_chain"]
        graph, _ = build_ap003_case(self.positive, override)
        self.assertIn("HAS_ROLE", {item.edge_type for item in graph.edges})
        self.assertEqual(PathEngine().find_paths(graph, self.template), [])

    def test_wildcard_s3_capability_can_reach_matching_sensitive_bucket(self):
        values = copy.deepcopy(self.positive)
        values["capability"]["actions"] = ["s3:*"]
        values["capability"]["access"] = ["READ", "WRITE"]
        values["capability"]["resource_patterns"] = ["*"]
        graph, _ = build_ap003_case(values)
        paths = PathEngine().find_paths(graph, self.template)
        edge_index = {item.id: item for item in graph.edges}
        self.assertEqual(len(paths), 2)
        self.assertEqual(
            {edge_index[path.path_edge_ids[-1]].edge_type for path in paths},
            {"CAN_READ", "CAN_WRITE"},
        )

    def test_path_is_deterministic_and_round_trips(self):
        graph, _ = build_ap003_case(self.positive)
        first = PathEngine().find_paths(graph, self.template)[0]
        second = PathEngine().find_paths(graph, self.template)[0]
        self.assertEqual(first.id, second.id)
        self.assertEqual(AttackPathResult.from_dict(first.to_dict()).to_dict(), first.to_dict())

    def test_existing_m05_fixture_does_not_invent_ap003_without_full_chain(self):
        context = ScanContext.offline("ap-southeast-1")
        context.account_id = "123456789012"
        context.session_id = "snapshot-m06-ap003-negative-integration"
        session = FixtureSession(combined_fixture("misconfigured"))
        run = CollectionRulePipeline(session, context).evaluate()
        calls_after_graph = list(session.call_log)
        self.assertEqual(PathEngine().find_paths(run.graph, self.template), [])
        self.assertEqual(session.call_log, calls_after_graph)


if __name__ == "__main__":
    unittest.main()
