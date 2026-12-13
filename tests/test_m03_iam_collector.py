import unittest
from pathlib import Path

from collectors.iam import IAMCollector
from core.inventory import InventorySnapshot
from core.runtime import ScanContext, ScanStatus
from tests.fixture_aws import FixtureSession


FIXTURES = Path(__file__).resolve().parent / "fixtures" / "m03"


def context():
    value = ScanContext.offline()
    value.account_id = "123456789012"
    return value


def collect(name):
    scan_context = context()
    session = FixtureSession.from_file(FIXTURES / name)
    result = IAMCollector(session, scan_context).collect()
    snapshot = InventorySnapshot(scan_context, [result])
    snapshot.validate_references()
    return session, result, snapshot


class IAMCollectorTests(unittest.TestCase):
    def test_normal_fixture_collects_principals_policies_and_pagination(self):
        session, result, snapshot = collect("iam_normal.json")

        self.assertEqual(result.status, ScanStatus.SUCCESS)
        self.assertEqual(
            len([item for item in result.resources if item.resource_type == "IAMUser"]),
            2,
        )
        resource_types = {item.resource_type for item in result.resources}
        self.assertTrue({"IAMUser", "IAMGroup", "IAMRole", "IAMInstanceProfile", "IAMPolicy", "ExternalPrincipal"}.issubset(resource_types))
        relation_types = {item.relationship_type.value for item in result.relationships}
        self.assertTrue({"MEMBER_OF", "ATTACHED_POLICY", "HAS_ROLE", "TRUSTS"}.issubset(relation_types))
        policy = next(item for item in result.resources if item.resource_type == "IAMPolicy")
        self.assertEqual(policy.properties["document"]["Statement"][0]["Action"], "s3:GetObject")
        self.assertEqual(len([item for item in session.call_log if item["operation"] == "list_users"]), 1)
        list_policies_call = next(
            item for item in session.call_log if item["operation"] == "list_policies"
        )
        self.assertEqual(
            list_policies_call["kwargs"],
            {"Scope": "All", "OnlyAttached": True},
        )
        snapshot.validate_references()

    def test_misconfigured_fixture_preserves_policy_trust_and_boundary(self):
        _, result, snapshot = collect("iam_misconfigured.json")

        self.assertEqual(result.status, ScanStatus.SUCCESS)
        managed = next(item for item in result.resources if item.resource_id and item.resource_id.endswith("/Administrator"))
        self.assertEqual(managed.properties["document"]["Statement"][0]["Action"], "*")
        inline = [item for item in result.resources if item.resource_type == "IAMInlinePolicy"]
        self.assertEqual(len(inline), 2)
        self.assertTrue(any(item.properties["document"]["Statement"][0]["Resource"] == "*" for item in inline))
        self.assertTrue(any(item.evidence.get("permission_boundary") for item in result.relationships))
        trust_target = next(item for item in result.resources if item.resource_type == "ExternalPrincipal")
        self.assertEqual(trust_target.name, "*")
        snapshot.validate_references()

    def test_access_denied_for_one_policy_keeps_user_and_records_issue(self):
        _, result, snapshot = collect("iam_access_denied.json")

        self.assertEqual(result.status, ScanStatus.PARTIAL)
        self.assertTrue(any(item.resource_id == "retained-user" for item in result.resources))
        self.assertFalse(any(item.resource_type == "IAMInlinePolicy" for item in result.resources))
        self.assertEqual(len(result.issues), 1)
        self.assertEqual(result.issues[0].error_code, "AccessDenied")
        self.assertEqual(result.issues[0].operation, "get_user_policy")
        snapshot.validate_references()

    def test_all_resource_and_relationship_ids_are_unique(self):
        _, result, _ = collect("iam_misconfigured.json")
        self.assertEqual(len({item.id for item in result.resources}), len(result.resources))
        self.assertEqual(len({item.id for item in result.relationships}), len(result.relationships))


if __name__ == "__main__":
    unittest.main()
