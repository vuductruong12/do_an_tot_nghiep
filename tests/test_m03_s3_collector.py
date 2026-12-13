import unittest
from pathlib import Path

from collectors.s3 import S3Collector
from core.inventory import InventorySnapshot
from core.runtime import ScanContext, ScanStatus
from tests.fixture_aws import FixtureSession


FIXTURES = Path(__file__).resolve().parent / "fixtures" / "m03"


def collect(name):
    context = ScanContext.offline()
    context.account_id = "123456789012"
    session = FixtureSession.from_file(FIXTURES / name)
    result = S3Collector(session, context).collect()
    snapshot = InventorySnapshot(context, [result])
    snapshot.validate_references()
    return session, result, snapshot


class S3CollectorTests(unittest.TestCase):
    def test_normal_fixture_collects_two_pages_and_real_bucket_regions(self):
        session, result, _ = collect("s3_normal.json")

        self.assertEqual(result.status, ScanStatus.SUCCESS)
        buckets = [item for item in result.resources if item.resource_type == "S3Bucket"]
        self.assertEqual(len(buckets), 2)
        self.assertEqual({item.region for item in buckets}, {"us-east-1", "eu-west-1"})
        self.assertTrue(all(item.properties["versioning"]["Status"] == "Enabled" for item in buckets))
        self.assertEqual(len([item for item in session.call_log if item["operation"] == "list_buckets"]), 1)

    def test_misconfigured_fixture_preserves_policy_acl_and_missing_config(self):
        _, result, _ = collect("s3_misconfigured.json")

        self.assertEqual(result.status, ScanStatus.SUCCESS)
        bucket = next(item for item in result.resources if item.resource_type == "S3Bucket")
        self.assertEqual(bucket.properties["policy"]["Statement"][0]["Principal"], "*")
        self.assertIn("AllUsers", bucket.properties["acl"]["Grants"][0]["Grantee"]["URI"])
        self.assertIsNone(bucket.properties["ownership_controls"])
        self.assertIsNone(bucket.properties["encryption"])
        self.assertEqual(bucket.properties["versioning"], {})
        self.assertEqual(bucket.properties["public_access_block"]["BlockPublicPolicy"], False)
        self.assertEqual(result.issues, [])

    def test_access_denied_is_distinct_from_missing_configuration(self):
        _, result, _ = collect("s3_access_denied.json")

        self.assertEqual(result.status, ScanStatus.PARTIAL)
        buckets = [item for item in result.resources if item.resource_type == "S3Bucket"]
        self.assertEqual({item.resource_id for item in buckets}, {"readable-bucket", "restricted-bucket"})
        self.assertEqual(len(result.issues), 1)
        self.assertEqual(result.issues[0].error_code, "AccessDenied")
        self.assertEqual(result.issues[0].operation, "get_bucket_policy")

    def test_account_public_access_block_is_a_resource(self):
        _, result, _ = collect("s3_normal.json")
        account_setting = next(
            item for item in result.resources if item.resource_type == "S3AccountPublicAccessBlock"
        )
        self.assertTrue(account_setting.properties["configuration"]["RestrictPublicBuckets"])


if __name__ == "__main__":
    unittest.main()
