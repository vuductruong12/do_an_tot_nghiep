import unittest
from pathlib import Path

from collectors.iam import IAMCollector
from core.inventory import CollectorResult, InventorySnapshot
from core.runtime import ScanContext
from core.schemas import Relationship, Resource
from rules.engine import RuleEngine
from rules.iam import (
    IAMPolicyAllowAllRule,
    IAMPolicyServiceWildcardRule,
    IAMPrincipalS3AccessRule,
    IAMRoleEC2TrustRule,
)
from tests.fixture_aws import FixtureSession


FIXTURES = Path(__file__).resolve().parent / "fixtures" / "m03"


def context():
    value = ScanContext.offline()
    value.account_id = "123456789012"
    return value


def policy_snapshot(statement, *, attached=True, principal_type="IAMRole", boundary=False):
    scan_context = context()
    principal = Resource(
        resource_type=principal_type,
        resource_id="principal-1",
        resource_arn=f"arn:aws:iam::123456789012:role/principal-1" if principal_type == "IAMRole" else None,
        account_id=scan_context.account_id,
        region=scan_context.region,
        name="principal-1",
    )
    policy = Resource(
        resource_type="IAMPolicy",
        resource_id="arn:aws:iam::123456789012:policy/test-policy",
        resource_arn="arn:aws:iam::123456789012:policy/test-policy",
        account_id=scan_context.account_id,
        region=scan_context.region,
        name="test-policy",
        properties={"document": {"Version": "2012-10-17", "Statement": statement}},
    )
    resources = [principal, policy]
    relationships = []
    if attached:
        relationships.append(Relationship(
            source_id=principal.id,
            target_id=policy.id,
            relationship_type="ATTACHED_POLICY",
            account_id=scan_context.account_id,
            region=scan_context.region,
        ))
    if boundary:
        boundary_policy = Resource(
            resource_type="IAMPolicy",
            resource_id="arn:aws:iam::123456789012:policy/boundary",
            resource_arn="arn:aws:iam::123456789012:policy/boundary",
            account_id=scan_context.account_id,
            region=scan_context.region,
            name="boundary",
            properties={"document": {"Statement": []}},
        )
        resources.append(boundary_policy)
        relationships.append(Relationship(
            source_id=principal.id,
            target_id=boundary_policy.id,
            relationship_type="ATTACHED_POLICY",
            account_id=scan_context.account_id,
            region=scan_context.region,
            evidence={"permission_boundary": True},
        ))
    return InventorySnapshot(scan_context, [CollectorResult(
        collector="iam",
        resources=resources,
        relationships=relationships,
        attempted_operations=1,
        successful_operations=1,
    )])


def role_snapshot(trust_policy):
    scan_context = context()
    role = Resource(
        resource_type="IAMRole",
        resource_id="web-role",
        resource_arn="arn:aws:iam::123456789012:role/web-role",
        account_id=scan_context.account_id,
        region=scan_context.region,
        properties={"trust_policy": trust_policy},
    )
    return InventorySnapshot(scan_context, [CollectorResult(
        collector="iam", resources=[role], attempted_operations=1, successful_operations=1
    )])


def ids(result):
    return {item["rule_id"] for item in result.findings}


class IAMRuleTests(unittest.TestCase):
    def test_allow_all_positive_string_and_negative_deny(self):
        positive = policy_snapshot({"Effect": "Allow", "Action": "*", "Resource": "*"})
        negative = policy_snapshot({"Effect": "Deny", "Action": "*", "Resource": "*"})
        rule = IAMPolicyAllowAllRule()
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(positive)), {"IAM_POLICY_ALLOW_ALL"})
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(negative)), set())

    def test_service_wildcard_positive_list_and_negative_exact_action(self):
        positive = policy_snapshot({"Effect": "Allow", "Action": ["ec2:*", "s3:GetObject"], "Resource": ["*"]})
        negative = policy_snapshot({"Effect": "Allow", "Action": "ec2:DescribeInstances", "Resource": "*"})
        rule = IAMPolicyServiceWildcardRule()
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(positive)), {"IAM_POLICY_SERVICE_WILDCARD"})
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(negative)), set())

    def test_s3_subset_read_write_positive_and_wildcard_not_duplicated(self):
        positive = policy_snapshot({
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:PutObject"],
            "Resource": ["arn:aws:s3:::target/*"],
        })
        wildcard = policy_snapshot({"Effect": "Allow", "Action": "s3:*", "Resource": "*"})
        rule = IAMPrincipalS3AccessRule()
        result = RuleEngine((rule,)).evaluate(positive)
        self.assertEqual(ids(result), {"IAM_PRINCIPAL_S3_ACCESS"})
        self.assertEqual(result.findings[0]["evidence"]["access"], "READ_WRITE")
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(wildcard)), set())

    def test_unattached_policy_does_not_create_principal_finding(self):
        snapshot = policy_snapshot(
            {"Effect": "Allow", "Action": "*", "Resource": "*"},
            attached=False,
        )
        result = RuleEngine((IAMPolicyAllowAllRule(),)).evaluate(snapshot)
        self.assertEqual(result.findings, [])

    def test_permission_boundary_is_not_treated_as_grant_and_is_disclosed(self):
        snapshot = policy_snapshot(
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::target/*"},
            boundary=True,
        )
        result = RuleEngine((IAMPrincipalS3AccessRule(),)).evaluate(snapshot)
        self.assertEqual(len(result.findings), 1)
        self.assertTrue(any("permission boundary" in item.lower() for item in result.findings[0]["assumptions"]))

    def test_ec2_trust_positive_and_other_service_negative(self):
        positive = role_snapshot({
            "Statement": {"Effect": "Allow", "Principal": {"Service": ["ec2.amazonaws.com"]}, "Action": ["sts:AssumeRole"]}
        })
        negative = role_snapshot({
            "Statement": {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
        })
        rule = IAMRoleEC2TrustRule()
        result = RuleEngine((rule,)).evaluate(positive)
        self.assertEqual(ids(result), {"IAM_ROLE_TRUSTS_EC2"})
        self.assertEqual(result.findings[0]["severity"], "INFO")
        self.assertTrue(result.findings[0]["assumptions"])
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(negative)), set())

    def test_access_denied_is_not_converted_to_iam_finding(self):
        scan_context = context()
        session = FixtureSession.from_file(FIXTURES / "iam_access_denied.json")
        collector_result = IAMCollector(session, scan_context).collect()
        snapshot = InventorySnapshot(scan_context, [collector_result])
        result = RuleEngine((
            IAMPolicyAllowAllRule(),
            IAMPolicyServiceWildcardRule(),
            IAMPrincipalS3AccessRule(),
            IAMRoleEC2TrustRule(),
        )).evaluate(snapshot)
        self.assertEqual(result.findings, [])
        self.assertEqual(collector_result.issues[0].error_code, "AccessDenied")

    def test_no_mfa_rule_is_registered_as_privilege_path(self):
        default_ids = {rule.rule_id for rule in RuleEngine().rules}
        self.assertNotIn("IAM_USER_WITHOUT_MFA", default_ids)


if __name__ == "__main__":
    unittest.main()
