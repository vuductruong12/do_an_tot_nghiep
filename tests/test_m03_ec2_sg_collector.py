import unittest
from pathlib import Path

from collectors.ec2_sg import EC2SecurityGroupCollector
from core.inventory import InventorySnapshot
from core.runtime import ScanContext, ScanStatus
from core.schemas import SchemaValidationError
from tests.fixture_aws import FixtureSession


FIXTURES = Path(__file__).resolve().parent / "fixtures" / "m03"


def context(account_id="123456789012", region="ap-southeast-1"):
    value = ScanContext.offline(region)
    value.account_id = account_id
    return value


def collect(fixture_name, scan_context=None):
    session = FixtureSession.from_file(FIXTURES / fixture_name)
    result = EC2SecurityGroupCollector(session, scan_context or context()).collect()
    snapshot = InventorySnapshot(scan_context or context(), [result])
    return session, result, snapshot


class EC2SecurityGroupCollectorTests(unittest.TestCase):
    def test_normal_fixture_collects_complete_inventory_and_pagination(self):
        scan_context = context()
        session, result, snapshot = collect("ec2_sg_normal.json", scan_context)

        self.assertEqual(result.status, ScanStatus.SUCCESS)
        self.assertEqual(result.attempted_operations, 6)
        self.assertEqual(result.successful_operations, 6)
        self.assertEqual(
            len([item for item in result.resources if item.resource_type == "EC2Instance"]),
            2,
        )
        self.assertEqual(
            {item.relationship_type.value for item in result.relationships},
            {
                "HAS_NETWORK_INTERFACE",
                "IN_SUBNET",
                "USES_INSTANCE_PROFILE",
                "SECURED_BY",
                "ATTACHED_TO",
                "USES_ROUTE_TABLE",
            },
        )
        snapshot.validate_references()
        describe_instances_calls = [
            item for item in session.call_log if item["operation"] == "describe_instances"
        ]
        self.assertEqual(len(describe_instances_calls), 1)

    def test_misconfigured_fixture_preserves_reachability_inputs(self):
        _, result, snapshot = collect("ec2_sg_misconfigured.json", context())

        self.assertEqual(result.status, ScanStatus.SUCCESS)
        instance = next(item for item in result.resources if item.resource_type == "EC2Instance")
        security_group = next(item for item in result.resources if item.resource_type == "SecurityGroup")
        route_table = next(item for item in result.resources if item.resource_type == "RouteTable")
        self.assertEqual(instance.properties["public_ip"], "203.0.113.10")
        self.assertEqual(instance.properties["metadata_options"]["HttpTokens"], "optional")
        self.assertEqual(security_group.properties["ingress"][0]["protocol"], "-1")
        self.assertEqual(security_group.properties["ingress"][0]["ipv4_ranges"], ["0.0.0.0/0"])
        self.assertEqual(security_group.properties["ingress"][0]["ipv6_ranges"], ["::/0"])
        self.assertEqual(route_table.properties["routes"][0]["GatewayId"], "igw-2")
        snapshot.validate_references()

    def test_access_denied_on_one_operation_keeps_other_resources(self):
        _, result, snapshot = collect("ec2_sg_access_denied.json", context())

        self.assertEqual(result.status, ScanStatus.PARTIAL)
        self.assertEqual(result.successful_operations, 5)
        self.assertTrue(any(item.resource_id == "i-retained" for item in result.resources))
        self.assertEqual(len(result.issues), 1)
        self.assertEqual(result.issues[0].error_code, "AccessDenied")
        self.assertEqual(result.issues[0].operation, "describe_security_groups")
        snapshot.validate_references()

    def test_resource_ids_are_unique_across_accounts_and_regions(self):
        first_context = context("111111111111", "ap-southeast-1")
        second_context = context("222222222222", "us-east-1")
        _, first, _ = collect("ec2_sg_normal.json", first_context)
        _, second, _ = collect("ec2_sg_normal.json", second_context)

        self.assertTrue({item.id for item in first.resources}.isdisjoint({item.id for item in second.resources}))

    def test_missing_account_id_is_rejected_without_api_calls(self):
        missing_context = ScanContext.offline()
        session = FixtureSession.from_file(FIXTURES / "ec2_sg_normal.json")

        result = EC2SecurityGroupCollector(session, missing_context).collect()

        self.assertEqual(result.status, ScanStatus.FAILED)
        self.assertEqual(result.issues[0].error_code, "MissingAccountId")
        self.assertEqual(session.call_log, [])

    def test_inventory_rejects_orphan_relationship(self):
        _, result, snapshot = collect("ec2_sg_normal.json", context())
        result.relationships[0].target_id = "resource-missing"
        with self.assertRaisesRegex(SchemaValidationError, "missing target"):
            snapshot.validate_references()


if __name__ == "__main__":
    unittest.main()
