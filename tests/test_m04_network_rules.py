import unittest
from pathlib import Path

from collectors.ec2_sg import EC2SecurityGroupCollector
from core.inventory import CollectorResult, InventorySnapshot
from core.runtime import ScanContext
from core.schemas import Resource
from rules.engine import RuleEngine
from rules.network import (
    EC2IMDSv1AllowedRule,
    EC2PublicNetworkPathRule,
    SecurityGroupOpenAllWorldRule,
    SecurityGroupOpenRDPWorldRule,
    SecurityGroupOpenSSHWorldRule,
)
from tests.fixture_aws import FixtureSession


FIXTURES = Path(__file__).resolve().parent / "fixtures" / "m03"


def context():
    value = ScanContext.offline()
    value.account_id = "123456789012"
    return value


def sg_snapshot(permission):
    scan_context = context()
    group = Resource(
        resource_type="SecurityGroup",
        resource_id="sg-rule-test",
        resource_arn=None,
        account_id=scan_context.account_id,
        region=scan_context.region,
        name="rule-test",
        properties={"ingress": [permission], "egress": []},
    )
    return InventorySnapshot(scan_context, [CollectorResult(
        collector="ec2_sg",
        resources=[group],
        attempted_operations=1,
        successful_operations=1,
    )])


def collected_snapshot(fixture):
    scan_context = context()
    session = FixtureSession.from_file(FIXTURES / fixture)
    result = EC2SecurityGroupCollector(session, scan_context).collect()
    return InventorySnapshot(scan_context, [result])


def ids(result):
    return {item["rule_id"] for item in result.findings}


class NetworkRuleTests(unittest.TestCase):
    def test_ssh_world_positive_ipv6_range_and_negative_web(self):
        positive = sg_snapshot({
            "protocol": "tcp", "from_port": 20, "to_port": 25,
            "ipv4_ranges": [], "ipv6_ranges": ["::/0"],
            "prefix_list_ids": [], "referenced_groups": [],
        })
        negative = sg_snapshot({
            "protocol": "tcp", "from_port": 443, "to_port": 443,
            "ipv4_ranges": ["0.0.0.0/0"], "ipv6_ranges": [],
            "prefix_list_ids": [], "referenced_groups": [],
        })
        rule = SecurityGroupOpenSSHWorldRule()
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(positive)), {"SG_OPEN_SSH_WORLD"})
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(negative)), set())

    def test_rdp_world_positive_and_negative_private_source(self):
        positive = sg_snapshot({
            "protocol": "6", "from_port": 3389, "to_port": 3389,
            "ipv4_ranges": ["0.0.0.0/0"], "ipv6_ranges": [],
            "prefix_list_ids": [], "referenced_groups": [],
        })
        negative = sg_snapshot({
            "protocol": "tcp", "from_port": 3389, "to_port": 3389,
            "ipv4_ranges": ["10.0.0.0/8"], "ipv6_ranges": [],
            "prefix_list_ids": [], "referenced_groups": [],
        })
        rule = SecurityGroupOpenRDPWorldRule()
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(positive)), {"SG_OPEN_RDP_WORLD"})
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(negative)), set())

    def test_all_world_positive_does_not_duplicate_ssh_or_rdp(self):
        snapshot = sg_snapshot({
            "protocol": "-1", "from_port": None, "to_port": None,
            "ipv4_ranges": ["0.0.0.0/0"], "ipv6_ranges": ["::/0"],
            "prefix_list_ids": [], "referenced_groups": [],
        })
        result = RuleEngine((
            SecurityGroupOpenAllWorldRule(),
            SecurityGroupOpenSSHWorldRule(),
            SecurityGroupOpenRDPWorldRule(),
        )).evaluate(snapshot)
        self.assertEqual(ids(result), {"SG_OPEN_ALL_WORLD"})
        self.assertEqual(len(result.findings), 1)

    def test_all_world_negative_for_single_web_port(self):
        snapshot = sg_snapshot({
            "protocol": "tcp", "from_port": 80, "to_port": 80,
            "ipv4_ranges": ["0.0.0.0/0"], "ipv6_ranges": [],
            "prefix_list_ids": [], "referenced_groups": [],
        })
        self.assertEqual(
            ids(RuleEngine((SecurityGroupOpenAllWorldRule(),)).evaluate(snapshot)),
            set(),
        )

    def test_public_network_path_requires_public_ip_route_igw_sg_and_attachment(self):
        positive = collected_snapshot("ec2_sg_misconfigured.json")
        negative = collected_snapshot("ec2_sg_normal.json")
        rule = EC2PublicNetworkPathRule()
        result = RuleEngine((rule,)).evaluate(positive)
        self.assertEqual(ids(result), {"EC2_PUBLIC_NETWORK_PATH"})
        self.assertTrue(result.findings[0]["evidence"]["resource_ids"])
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(negative)), set())

    def test_imdsv1_rule_is_potential_not_confirmed_exposure(self):
        positive = collected_snapshot("ec2_sg_misconfigured.json")
        negative = collected_snapshot("ec2_sg_normal.json")
        rule = EC2IMDSv1AllowedRule()
        result = RuleEngine((rule,)).evaluate(positive)
        self.assertEqual(ids(result), {"EC2_IMDSV1_ALLOWED"})
        self.assertFalse(result.findings[0]["evidence"]["credential_exposure_confirmed"])
        self.assertTrue(result.findings[0]["assumptions"])
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(negative)), set())

    def test_access_denied_is_not_a_network_finding(self):
        snapshot = collected_snapshot("ec2_sg_access_denied.json")
        result = RuleEngine((
            SecurityGroupOpenAllWorldRule(),
            SecurityGroupOpenSSHWorldRule(),
            SecurityGroupOpenRDPWorldRule(),
            EC2PublicNetworkPathRule(),
        )).evaluate(snapshot)
        self.assertEqual(result.findings, [])


if __name__ == "__main__":
    unittest.main()
