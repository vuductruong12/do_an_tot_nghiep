import copy
import json
import unittest
from pathlib import Path

from core.graph_builder import GraphBuilder
from core.inventory import CollectorResult, InventorySnapshot
from core.path_engine import PathEngine
from core.path_schema import AttackPathResult, load_path_templates
from core.pipeline import CollectionRulePipeline
from core.runtime import ScanContext
from core.schemas import Resource
from rules.engine import RuleEngine
from rules.s3 import S3BucketPolicyPublicRule, S3PublicReadRule, S3PublicWriteRule
from tests.fixture_aws import FixtureSession
from tests.m06_graph_fixture import build_graph, load_json


PROJECT_ROOT = Path(__file__).resolve().parents[1]
M03_FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "m03"
M06_FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "m06"
CATALOG = PROJECT_ROOT / "rules" / "attack_path_rules.json"
ACCOUNT = "123456789012"
REGION = "ap-southeast-1"
NOW = "2026-09-06T07:00:00Z"
PUBLIC_RULES = (S3PublicReadRule(), S3PublicWriteRule(), S3BucketPolicyPublicRule())


def ap002_template():
    return next(item for item in load_path_templates(CATALOG) if item.path_rule_id == "AP-002")


def build_s3_case(case):
    context = ScanContext.offline(REGION)
    context.account_id = ACCOUNT
    context.session_id = f"snapshot-ap002-{case['bucket']}"
    account_bpa = Resource(
        resource_type="S3AccountPublicAccessBlock",
        resource_id=ACCOUNT,
        resource_arn=None,
        account_id=ACCOUNT,
        region=REGION,
        properties={"configuration": case.get("account_bpa")},
        observed_at=NOW,
    )
    bucket = Resource(
        resource_type="S3Bucket",
        resource_id=case["bucket"],
        resource_arn=f"arn:aws:s3:::{case['bucket']}",
        account_id=ACCOUNT,
        region=REGION,
        name=case["bucket"],
        properties={
            "policy": case.get("policy"),
            "acl": case.get("acl") or {"Grants": []},
            "public_access_block": case.get("bucket_bpa"),
            "ownership_controls": case.get("ownership_controls"),
        },
        observed_at=NOW,
    )
    snapshot = InventorySnapshot(
        context,
        [CollectorResult(
            collector="s3",
            resources=[account_bpa, bucket],
            attempted_operations=1,
            successful_operations=1,
        )],
        observed_at=NOW,
    )
    result = RuleEngine(PUBLIC_RULES).evaluate(snapshot)
    graph = GraphBuilder().build(snapshot, result.findings)
    return snapshot, result, graph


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


class M06PathEngineAP002Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.positive = load_json(M06_FIXTURES / "ap002_positive.json")["cases"]
        cls.negative = load_json(M06_FIXTURES / "ap002_negative.json")["cases"]
        cls.template = ap002_template()

    def test_effective_public_policy_read_produces_confirmed_ap002(self):
        _, _, graph = build_s3_case(self.positive["effective_public_policy_read"])
        paths = PathEngine().find_paths(graph, self.template)
        self.assertEqual(len(paths), 1)
        self.assertEqual(paths[0].path_rule_id, "AP-002")
        self.assertEqual(paths[0].status.value, "CONFIRMED")
        edge = next(item for item in graph.edges if item.id == paths[0].path_edge_ids[0])
        self.assertEqual(edge.edge_type, "CAN_READ")

    def test_effective_public_acl_write_produces_confirmed_ap002(self):
        _, _, graph = build_s3_case(self.positive["effective_public_acl_write"])
        paths = PathEngine().find_paths(graph, self.template)
        self.assertEqual(len(paths), 1)
        edge = next(item for item in graph.edges if item.id == paths[0].path_edge_ids[0])
        self.assertEqual(edge.edge_type, "CAN_WRITE")

    def test_existing_policy_is_not_neutralized_by_block_public_policy_alone(self):
        _, result, graph = build_s3_case(
            self.positive["existing_policy_with_block_public_policy_only"]
        )
        self.assertIn("S3_PUBLIC_READ", {item["rule_id"] for item in result.findings})
        self.assertEqual(len(PathEngine().find_paths(graph, self.template)), 1)

    def test_all_blocked_or_private_cases_produce_no_ap002(self):
        engine = PathEngine()
        for name, case in self.negative.items():
            with self.subTest(name=name):
                _, _, graph = build_s3_case(case)
                self.assertEqual(
                    len(engine.find_paths(graph, self.template)),
                    case["expected_path_count"],
                )

    def test_bucket_owner_enforced_prevents_acl_based_path(self):
        case = self.negative["public_acl_disabled_by_bucket_owner_enforced"]
        _, result, graph = build_s3_case(case)
        self.assertNotIn("S3_PUBLIC_READ", {item["rule_id"] for item in result.findings})
        self.assertEqual(PathEngine().find_paths(graph, self.template), [])

    def test_public_configuration_finding_remains_non_traversal_annotation(self):
        case = self.negative["public_configuration_annotation_only"]
        _, result, graph = build_s3_case(case)
        self.assertEqual({item["rule_id"] for item in result.findings}, {"S3_BUCKET_POLICY_PUBLIC"})
        annotations = [item for item in graph.edges if item.edge_class.value == "ANNOTATION"]
        self.assertTrue(annotations)
        self.assertTrue(all(not item.traversal_allowed for item in annotations))
        self.assertEqual(PathEngine().find_paths(graph, self.template), [])

    def test_public_wildcard_read_write_creates_two_distinct_paths(self):
        case = copy.deepcopy(self.positive["effective_public_policy_read"])
        case["bucket"] = "public-read-write"
        case["policy"]["Statement"]["Action"] = "s3:*"
        case["policy"]["Statement"]["Resource"] = "arn:aws:s3:::public-read-write/*"
        _, _, graph = build_s3_case(case)
        paths = PathEngine().find_paths(graph, self.template)
        edge_index = {item.id: item for item in graph.edges}
        self.assertEqual(len(paths), 2)
        self.assertEqual(
            {edge_index[item.path_edge_ids[0]].edge_type for item in paths},
            {"CAN_READ", "CAN_WRITE"},
        )
        self.assertEqual(len({item.id for item in paths}), 2)

    def test_path_preserves_effective_access_evidence(self):
        _, _, graph = build_s3_case(self.positive["effective_public_policy_read"])
        path = PathEngine().find_paths(graph, self.template)[0]
        finding_evidence = next(iter(path.evidence["steps"][0]["evidence"]["findings"].values()))
        self.assertTrue(finding_evidence["effective"])
        self.assertIn("BUCKET_POLICY", finding_evidence["effective_sources"])
        self.assertFalse(finding_evidence["effective_public_access_block"]["RestrictPublicBuckets"])

    def test_path_result_is_stable_and_round_trips(self):
        _, _, graph = build_s3_case(self.positive["effective_public_policy_read"])
        first = PathEngine().find_paths(graph, self.template)[0]
        second = PathEngine().find_paths(graph, self.template)[0]
        self.assertEqual(first.id, second.id)
        self.assertEqual(AttackPathResult.from_dict(first.to_dict()).to_dict(), first.to_dict())

    def test_role_permission_to_bucket_is_not_public_s3_path(self):
        payload = {
            "nodes": [
                {"key": "role", "node_type": "IAMRole", "resource_id": "role", "resource_arn": f"arn:aws:iam::{ACCOUNT}:role/role", "account_id": ACCOUNT, "region": REGION},
                {"key": "bucket", "node_type": "S3Bucket", "resource_id": "private", "resource_arn": "arn:aws:s3:::private", "account_id": ACCOUNT, "region": REGION},
            ],
            "edges": [
                {"source": "role", "target": "bucket", "edge_type": "CAN_READ", "edge_class": "PERMISSION", "traversal_allowed": True}
            ],
        }
        self.assertEqual(PathEngine().find_paths(build_graph(payload), self.template), [])

    def test_end_to_end_m05_graph_produces_ap002_without_new_api_calls(self):
        context = ScanContext.offline(REGION)
        context.account_id = ACCOUNT
        context.session_id = "snapshot-m06-ap002-integration"
        session = FixtureSession(combined_fixture("misconfigured"))
        run = CollectionRulePipeline(session, context).evaluate()
        calls_after_graph = list(session.call_log)
        paths = PathEngine().find_paths(run.graph, self.template)
        self.assertEqual(session.call_log, calls_after_graph)
        self.assertEqual(len(paths), 1)
        self.assertEqual(paths[0].path_rule_id, "AP-002")


if __name__ == "__main__":
    unittest.main()
