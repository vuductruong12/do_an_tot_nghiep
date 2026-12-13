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
from core.schemas import Finding, Relationship, Resource
from rules.engine import RuleEngine
from rules.network import EC2IMDSv1AllowedRule
from tests.fixture_aws import FixtureSession
from tests.m06_graph_fixture import load_json


PROJECT_ROOT = Path(__file__).resolve().parents[1]
M03_FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "m03"
M06_FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "m06"
CATALOG = PROJECT_ROOT / "rules" / "attack_path_rules.json"
NOW = "2026-09-06T09:00:00Z"


def ap004_template():
    return next(item for item in load_path_templates(CATALOG) if item.path_rule_id == "AP-004")


def build_ap004_case(base, override=None):
    values = copy.deepcopy(base)
    override = override or {}
    for key in ("metadata_options", "network_reachable", "relationships", "bucket_tags"):
        if key in override:
            values[key] = copy.deepcopy(override[key])
    if "capability_resource_patterns" in override:
        values["capability"]["resource_patterns"] = list(
            override["capability_resource_patterns"]
        )

    account = values["account_id"]
    region = values["region"]
    context = ScanContext.offline(region)
    context.account_id = account
    context.session_id = "snapshot-m06-ap004"
    resources = {
        "instance": Resource(
            resource_type="EC2Instance",
            resource_id=values["instance_id"],
            resource_arn=f"arn:aws:ec2:{region}:{account}:instance/{values['instance_id']}",
            account_id=account,
            region=region,
            name=values["instance_id"],
            properties={
                "public_ip": "203.0.113.40" if values["network_reachable"] else None,
                "metadata_options": values["metadata_options"],
            },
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
            evidence={"source": "ap004-fixture"},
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
    imds_result = RuleEngine((EC2IMDSv1AllowedRule(),)).evaluate(snapshot)
    findings = list(imds_result.findings)
    if values["network_reachable"]:
        findings.append(Finding(
            rule_id="EC2_PUBLIC_NETWORK_PATH",
            rule_version="1.0.0",
            title="EC2 instance has an effective public network path",
            service="EC2",
            resource_type="EC2Instance",
            resource_id=resources["instance"].resource_id,
            resource_arn=resources["instance"].resource_arn,
            account_id=account,
            region=region,
            severity="HIGH",
            category="NETWORK_EXPOSURE",
            confidence="HIGH",
            description="Fixture confirms public IP, effective ingress and Internet Gateway route.",
            evidence={
                "public_ip": "203.0.113.40",
                "route_destination": "0.0.0.0/0",
                "internet_gateway_id": "igw-ap004",
                "matching_permissions": [{"cidr": "0.0.0.0/0", "port": 443}],
            },
            attack_effect="internet_to_ec2",
            tags=["entry"],
            observed_at=NOW,
        ))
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
    graph = GraphBuilder().build(snapshot, findings, [capability])
    return graph, capability, findings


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


class M06PathEngineAP004Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.positive = load_json(M06_FIXTURES / "ap004_positive.json")
        cls.negative = load_json(M06_FIXTURES / "ap004_negative.json")["cases"]
        cls.template = ap004_template()

    def test_complete_imdsv1_chain_produces_ap004(self):
        graph, _, _ = build_ap004_case(self.positive)
        paths = PathEngine().find_paths(graph, self.template)
        self.assertEqual(len(paths), 1)
        path = paths[0]
        nodes = {item.id: item for item in graph.nodes}
        edges = {item.id: item for item in graph.edges}
        self.assertEqual(path.path_rule_id, "AP-004")
        self.assertEqual(
            [nodes[item].node_type for item in path.path_node_ids],
            ["Internet", "EC2Instance", "IAMRole", "S3Bucket"],
        )
        self.assertEqual(
            [edges[item].edge_type for item in path.path_edge_ids],
            ["REACHABLE_FROM_INTERNET", "POTENTIAL_CREDENTIAL_ACCESS", "CAN_READ"],
        )

    def test_path_is_potential_and_keeps_runtime_assumptions(self):
        graph, _, _ = build_ap004_case(self.positive)
        path = PathEngine().find_paths(graph, self.template)[0]
        self.assertEqual(path.status.value, "POTENTIAL")
        self.assertEqual(path.confidence.value, "MEDIUM")
        self.assertIn(
            "runtime exploitation such as SSRF or code execution is not proven",
            path.assumptions,
        )
        self.assertTrue(any("request primitive" in item for item in path.assumptions))

    def test_condition_step_preserves_imds_evidence_and_finding(self):
        graph, _, findings = build_ap004_case(self.positive)
        path = PathEngine().find_paths(graph, self.template)[0]
        condition = path.evidence["steps"][1]
        self.assertEqual(condition["edge_type"], "POTENTIAL_CREDENTIAL_ACCESS")
        evidence = next(iter(condition["evidence"]["findings"].values()))
        self.assertEqual(evidence["metadata_options"]["HttpTokens"], "optional")
        self.assertFalse(evidence["credential_exposure_confirmed"])
        expected_ids = sorted(
            item.id if isinstance(item, Finding) else item["id"] for item in findings
        )
        self.assertEqual(path.contributing_findings, expected_ids)

    def test_all_negative_fixtures_produce_no_ap004(self):
        engine = PathEngine()
        for name, override in self.negative.items():
            with self.subTest(name=name):
                graph, _, _ = build_ap004_case(self.positive, override)
                self.assertEqual(
                    len(engine.find_paths(graph, self.template)),
                    override["expected_path_count"],
                )

    def test_imdsv2_required_creates_no_condition_edge(self):
        graph, _, findings = build_ap004_case(self.positive, self.negative["imdsv2_required"])
        self.assertNotIn("EC2_IMDSV1_ALLOWED", {
            item.rule_id if isinstance(item, Finding) else item["rule_id"] for item in findings
        })
        self.assertNotIn("POTENTIAL_CREDENTIAL_ACCESS", {item.edge_type for item in graph.edges})
        self.assertEqual(PathEngine().find_paths(graph, self.template), [])

    def test_metadata_endpoint_disabled_creates_no_condition_edge(self):
        graph, _, _ = build_ap004_case(
            self.positive, self.negative["metadata_endpoint_disabled"]
        )
        self.assertNotIn("POTENTIAL_CREDENTIAL_ACCESS", {item.edge_type for item in graph.edges})
        self.assertEqual(PathEngine().find_paths(graph, self.template), [])

    def test_unreachable_instance_does_not_create_ap004(self):
        graph, _, _ = build_ap004_case(
            self.positive, self.negative["instance_not_reachable_from_internet"]
        )
        self.assertIn("POTENTIAL_CREDENTIAL_ACCESS", {item.edge_type for item in graph.edges})
        self.assertNotIn("REACHABLE_FROM_INTERNET", {item.edge_type for item in graph.edges})
        self.assertEqual(PathEngine().find_paths(graph, self.template), [])

    def test_missing_role_attachment_does_not_create_condition_edge(self):
        graph, _, _ = build_ap004_case(
            self.positive, self.negative["instance_profile_has_no_role"]
        )
        self.assertNotIn("POTENTIAL_CREDENTIAL_ACCESS", {item.edge_type for item in graph.edges})
        self.assertEqual(PathEngine().find_paths(graph, self.template), [])

    def test_wrong_target_and_non_sensitive_target_are_rejected(self):
        wrong_graph, _, _ = build_ap004_case(
            self.positive, self.negative["permission_targets_different_bucket"]
        )
        self.assertNotIn("CAN_READ", {item.edge_type for item in wrong_graph.edges})
        self.assertEqual(PathEngine().find_paths(wrong_graph, self.template), [])
        plain_graph, _, _ = build_ap004_case(
            self.positive, self.negative["target_bucket_not_sensitive"]
        )
        self.assertIn("CAN_READ", {item.edge_type for item in plain_graph.edges})
        self.assertEqual(PathEngine().find_paths(plain_graph, self.template), [])

    def test_path_is_deterministic_and_round_trips(self):
        graph, _, _ = build_ap004_case(self.positive)
        first = PathEngine().find_paths(graph, self.template)[0]
        second = PathEngine().find_paths(graph, self.template)[0]
        self.assertEqual(first.id, second.id)
        self.assertEqual(AttackPathResult.from_dict(first.to_dict()).to_dict(), first.to_dict())

    def test_existing_m05_fixture_does_not_invent_ap004_without_role_chain(self):
        context = ScanContext.offline("ap-southeast-1")
        context.account_id = "123456789012"
        context.session_id = "snapshot-m06-ap004-negative-integration"
        session = FixtureSession(combined_fixture("misconfigured"))
        run = CollectionRulePipeline(session, context).evaluate()
        calls_after_graph = list(session.call_log)
        self.assertEqual(PathEngine().find_paths(run.graph, self.template), [])
        self.assertEqual(session.call_log, calls_after_graph)


if __name__ == "__main__":
    unittest.main()
