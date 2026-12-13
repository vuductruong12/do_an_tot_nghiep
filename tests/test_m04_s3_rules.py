import unittest
from pathlib import Path

from collectors.s3 import S3Collector
from core.inventory import CollectorResult, InventorySnapshot
from core.runtime import ScanContext
from core.schemas import Resource
from rules.engine import RuleEngine
from rules.s3 import (
    S3BlockPublicAccessIncompleteRule,
    S3BucketPolicyPublicRule,
    S3PublicReadRule,
    S3PublicWriteRule,
    S3SensitiveBucketRule,
)
from tests.fixture_aws import FixtureSession


FIXTURES = Path(__file__).resolve().parent / "fixtures" / "m03"
ALL_BLOCKED = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}
ALL_OPEN = {key: False for key in ALL_BLOCKED}


def context():
    value = ScanContext.offline()
    value.account_id = "123456789012"
    return value


def s3_snapshot(*, policy=None, acl=None, account_bpa=None, bucket_bpa=None, ownership_controls=None, tags=None):
    scan_context = context()
    account = Resource(
        resource_type="S3AccountPublicAccessBlock",
        resource_id=scan_context.account_id,
        resource_arn=None,
        account_id=scan_context.account_id,
        region=scan_context.region,
        properties={"configuration": account_bpa},
    )
    bucket = Resource(
        resource_type="S3Bucket",
        resource_id="target-bucket",
        resource_arn="arn:aws:s3:::target-bucket",
        account_id=scan_context.account_id,
        region=scan_context.region,
        name="target-bucket",
        properties={
            "policy": policy,
            "acl": acl or {"Grants": []},
            "ownership_controls": ownership_controls,
            "public_access_block": bucket_bpa,
        },
        tags=tags or {},
    )
    return InventorySnapshot(scan_context, [CollectorResult(
        collector="s3",
        resources=[account, bucket],
        attempted_operations=2,
        successful_operations=2,
    )])


def public_policy(action):
    return {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Principal": "*",
            "Action": action,
            "Resource": ["arn:aws:s3:::target-bucket", "arn:aws:s3:::target-bucket/*"],
        },
    }


def ids(result):
    return {item["rule_id"] for item in result.findings}


class S3RuleTests(unittest.TestCase):
    def test_public_read_positive_and_blocked_negative(self):
        positive = s3_snapshot(policy=public_policy(["s3:GetObject", "s3:ListBucket"]), account_bpa=ALL_OPEN)
        negative = s3_snapshot(policy=public_policy("s3:GetObject"), account_bpa=ALL_BLOCKED)
        rule = S3PublicReadRule()
        result = RuleEngine((rule,)).evaluate(positive)
        self.assertEqual(ids(result), {"S3_PUBLIC_READ"})
        self.assertIn("BUCKET_POLICY", result.findings[0]["evidence"]["effective_sources"])
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(negative)), set())

    def test_public_write_positive_acl_and_ignored_acl_negative(self):
        acl = {"Grants": [{
            "Grantee": {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
            "Permission": "WRITE",
        }]}
        positive = s3_snapshot(acl=acl, account_bpa=ALL_OPEN)
        negative = s3_snapshot(acl=acl, account_bpa=ALL_BLOCKED)
        rule = S3PublicWriteRule()
        result = RuleEngine((rule,)).evaluate(positive)
        self.assertEqual(ids(result), {"S3_PUBLIC_WRITE"})
        self.assertIn("ACL", result.findings[0]["evidence"]["effective_sources"])
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(negative)), set())

    def test_bucket_owner_enforced_disables_public_acl_effect(self):
        acl = {"Grants": [{
            "Grantee": {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
            "Permission": "READ",
        }]}
        snapshot = s3_snapshot(
            acl=acl,
            account_bpa=ALL_OPEN,
            ownership_controls={"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]},
        )
        result = RuleEngine((S3PublicReadRule(),)).evaluate(snapshot)
        self.assertEqual(result.findings, [])

    def test_public_policy_blocked_is_reported_without_claiming_effective_access(self):
        positive = s3_snapshot(policy=public_policy("s3:GetObject"), account_bpa=ALL_BLOCKED)
        negative = s3_snapshot(
            policy={"Statement": {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:root"}, "Action": "s3:GetObject", "Resource": "arn:aws:s3:::target-bucket/*"}},
            account_bpa=ALL_OPEN,
        )
        rule = S3BucketPolicyPublicRule()
        result = RuleEngine((rule,)).evaluate(positive)
        self.assertEqual(ids(result), {"S3_BUCKET_POLICY_PUBLIC"})
        self.assertIn("does not claim effective", result.findings[0]["assumptions"][0])
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(negative)), set())

    def test_block_public_access_incomplete_positive_and_account_override_negative(self):
        positive = s3_snapshot(account_bpa=ALL_OPEN, bucket_bpa=ALL_OPEN)
        negative = s3_snapshot(account_bpa=ALL_BLOCKED, bucket_bpa=ALL_OPEN)
        rule = S3BlockPublicAccessIncompleteRule()
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(positive)), {"S3_BLOCK_PUBLIC_ACCESS_INCOMPLETE"})
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(negative)), set())

    def test_sensitive_tag_positive_and_untagged_negative(self):
        positive = s3_snapshot(account_bpa=ALL_BLOCKED, tags={"Sensitive": "true", "AssetValue": "HIGH"})
        negative = s3_snapshot(account_bpa=ALL_BLOCKED)
        rule = S3SensitiveBucketRule()
        result = RuleEngine((rule,)).evaluate(positive)
        self.assertEqual(ids(result), {"S3_SENSITIVE_BUCKET"})
        self.assertEqual(result.findings[0]["severity"], "INFO")
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(negative)), set())

    def test_same_public_policy_does_not_create_generic_duplicate(self):
        snapshot = s3_snapshot(policy=public_policy("s3:GetObject"), account_bpa=ALL_OPEN)
        result = RuleEngine((S3PublicReadRule(), S3BucketPolicyPublicRule())).evaluate(snapshot)
        self.assertEqual(ids(result), {"S3_PUBLIC_READ"})

    def test_access_denied_is_not_converted_to_s3_finding(self):
        scan_context = context()
        session = FixtureSession.from_file(FIXTURES / "s3_access_denied.json")
        collector_result = S3Collector(session, scan_context).collect()
        snapshot = InventorySnapshot(scan_context, [collector_result])
        result = RuleEngine((S3PublicReadRule(), S3PublicWriteRule(), S3BucketPolicyPublicRule())).evaluate(snapshot)
        self.assertEqual(result.findings, [])
        self.assertEqual(collector_result.issues[0].error_code, "AccessDenied")


if __name__ == "__main__":
    unittest.main()
