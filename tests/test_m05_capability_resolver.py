import inspect
import unittest

from core.capability_resolver import CapabilityResolver, capability_matches_resource
from core.graph_schema import Capability
from core.inventory import CollectorResult, InventorySnapshot
from core.runtime import ScanContext, ScanIssue
from core.schemas import Relationship, Resource


ACCOUNT = "123456789012"
OBSERVED_AT = "2026-09-06T03:00:00Z"


def snapshot_for(statement, *, boundary=False, issue=None, attached=True, document=True):
    context = ScanContext.offline()
    context.account_id = ACCOUNT
    context.session_id = "snapshot-m05-2"
    principal = Resource(
        resource_type="IAMRole",
        resource_id="app-role",
        resource_arn=f"arn:aws:iam::{ACCOUNT}:role/app-role",
        account_id=ACCOUNT,
        region=context.region,
        observed_at=OBSERVED_AT,
    )
    policy = Resource(
        resource_type="IAMPolicy",
        resource_id=f"arn:aws:iam::{ACCOUNT}:policy/app-policy",
        resource_arn=f"arn:aws:iam::{ACCOUNT}:policy/app-policy",
        account_id=ACCOUNT,
        region=context.region,
        properties={"document": {"Statement": statement} if document else None},
        observed_at=OBSERVED_AT,
    )
    resources = [principal, policy]
    relationships = []
    if attached:
        relationships.append(Relationship(
            source_id=principal.id,
            target_id=policy.id,
            relationship_type="ATTACHED_POLICY",
            account_id=ACCOUNT,
            region=context.region,
            observed_at=OBSERVED_AT,
        ))
    if boundary:
        boundary_policy = Resource(
            resource_type="IAMPolicy",
            resource_id=f"arn:aws:iam::{ACCOUNT}:policy/boundary",
            resource_arn=f"arn:aws:iam::{ACCOUNT}:policy/boundary",
            account_id=ACCOUNT,
            region=context.region,
            properties={"document": {"Statement": []}},
            observed_at=OBSERVED_AT,
        )
        resources.append(boundary_policy)
        relationships.append(Relationship(
            source_id=principal.id,
            target_id=boundary_policy.id,
            relationship_type="ATTACHED_POLICY",
            account_id=ACCOUNT,
            region=context.region,
            evidence={"permission_boundary": True},
            observed_at=OBSERVED_AT,
        ))
    result = CollectorResult(
        collector="iam",
        resources=resources,
        relationships=relationships,
        issues=[issue] if issue else [],
        attempted_operations=2,
        successful_operations=1 if issue else 2,
    )
    return InventorySnapshot(context, [result], observed_at=OBSERVED_AT), principal, policy


class CapabilityResolverTests(unittest.TestCase):
    def test_string_get_object_resolves_read_with_provenance(self):
        snapshot, principal, policy = snapshot_for({
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::target-bucket/*",
            "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-example"}},
        })
        finding = {
            "id": "finding-s3",
            "resource_id": principal.resource_id,
            "resource_arn": principal.resource_arn,
            "related_resources": [policy.id],
            "attack_effect": "iam_to_s3",
        }
        result = CapabilityResolver().resolve(snapshot, [finding])
        self.assertEqual(result.status, "COMPLETE")
        self.assertEqual(len(result.capabilities), 1)
        capability = result.capabilities[0]
        self.assertEqual([item.value for item in capability.access], ["READ"])
        self.assertEqual(capability.actions, ["s3:getobject"])
        self.assertEqual(capability.source_policy_ids, [policy.id])
        self.assertEqual(capability.source_finding_ids, ["finding-s3"])
        self.assertEqual(capability.conditions, {"StringEquals": {"aws:PrincipalOrgID": "o-example"}})

    def test_list_action_and_resource_resolve_combined_read_write(self):
        snapshot, _, _ = snapshot_for({
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:GetObject"],
            "Resource": ["arn:aws:s3:::target-bucket/*", "arn:aws:s3:::archive/*"],
        })
        result = CapabilityResolver().resolve(snapshot)
        self.assertEqual(len(result.capabilities), 1)
        self.assertEqual([item.value for item in result.capabilities[0].access], ["READ", "WRITE"])
        self.assertEqual(len(result.capabilities[0].resource_patterns), 2)

    def test_s3_wildcard_survives_without_a_finding(self):
        snapshot, _, _ = snapshot_for({"Effect": "Allow", "Action": "s3:*", "Resource": "*"})
        capabilities = CapabilityResolver().resolve(snapshot, []).capabilities
        self.assertEqual(len(capabilities), 1)
        self.assertEqual([item.value for item in capabilities[0].access], ["READ", "WRITE"])
        self.assertEqual(capabilities[0].source_finding_ids, [])

    def test_global_wildcard_emits_s3_and_assume_candidates(self):
        snapshot, _, _ = snapshot_for({"Effect": "Allow", "Action": "*", "Resource": "*"})
        capabilities = CapabilityResolver().resolve(snapshot).capabilities
        self.assertEqual({item.service for item in capabilities}, {"s3", "sts"})
        assume = next(item for item in capabilities if item.service == "sts")
        self.assertEqual([item.value for item in assume.access], ["ASSUME"])
        self.assertTrue(any("trust policy" in item for item in assume.assumptions))

    def test_sts_assume_role_is_only_a_candidate(self):
        target = f"arn:aws:iam::{ACCOUNT}:role/target"
        snapshot, _, _ = snapshot_for({"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": target})
        capability = CapabilityResolver().resolve(snapshot).capabilities[0]
        self.assertEqual(capability.service, "sts")
        self.assertEqual(capability.resource_patterns, [target])
        self.assertEqual(capability.confidence.value, "MEDIUM")

    def test_deny_is_not_a_grant_and_lowers_allow_confidence(self):
        snapshot, _, _ = snapshot_for([
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
            {"Effect": "Deny", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::private/*"},
        ])
        capabilities = CapabilityResolver().resolve(snapshot).capabilities
        self.assertEqual(len(capabilities), 1)
        self.assertEqual(capabilities[0].confidence.value, "LOW")
        self.assertTrue(any("Deny" in item for item in capabilities[0].assumptions))

    def test_permission_boundary_is_not_a_grant_and_is_disclosed(self):
        snapshot, _, _ = snapshot_for(
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": "*"}, boundary=True
        )
        capabilities = CapabilityResolver().resolve(snapshot).capabilities
        self.assertEqual(len(capabilities), 1)
        self.assertEqual(capabilities[0].confidence.value, "LOW")
        self.assertTrue(any("permission boundary" in item.lower() for item in capabilities[0].assumptions))

    def test_access_denied_and_missing_document_are_partial_not_absence(self):
        issue = ScanIssue(
            level="ERROR",
            stage="collection",
            plugin="iam",
            service="IAM",
            operation="get_policy_version",
            error_code="AccessDenied",
            message="denied",
        )
        snapshot, _, policy = snapshot_for({}, issue=issue, document=False)
        result = CapabilityResolver().resolve(snapshot)
        self.assertEqual(result.status, "PARTIAL")
        self.assertFalse(result.coverage_complete)
        self.assertEqual(result.unresolved_policy_ids, [policy.id])
        self.assertTrue(any("unknown" in item for item in result.limitations))

    def test_unattached_policy_is_not_resolved(self):
        snapshot, _, _ = snapshot_for(
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}, attached=False
        )
        self.assertEqual(CapabilityResolver().resolve(snapshot).capabilities, [])

    def test_not_action_or_not_resource_is_partial_and_not_a_grant(self):
        snapshot, _, policy = snapshot_for({
            "Effect": "Allow",
            "NotAction": "iam:*",
            "Resource": "*",
        })
        result = CapabilityResolver().resolve(snapshot)
        self.assertEqual(result.capabilities, [])
        self.assertEqual(result.status, "PARTIAL")
        self.assertEqual(result.unresolved_policy_ids, [policy.id])

    def test_s3_bucket_and_object_arn_matching_is_exact(self):
        snapshot, _, _ = snapshot_for({
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::target-bucket/prefix/*",
        })
        capability = CapabilityResolver().resolve(snapshot).capabilities[0]
        self.assertTrue(capability_matches_resource(
            capability, "arn:aws:s3:::target-bucket", resource_type="S3Bucket"
        ))
        self.assertTrue(capability_matches_resource(capability, "arn:aws:s3:::target-bucket/prefix/file.txt"))
        self.assertFalse(capability_matches_resource(
            capability, "arn:aws:s3:::target-bucket-copy", resource_type="S3Bucket"
        ))
        self.assertFalse(capability_matches_resource(capability, "arn:aws:s3:::other-bucket/prefix/file.txt"))

    def test_duplicate_semantics_merge_policy_provenance(self):
        snapshot, principal, policy = snapshot_for({
            "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::target/*"
        })
        second = Resource(
            resource_type="IAMInlinePolicy",
            resource_id="inline:role:app-role:copy",
            resource_arn=None,
            account_id=ACCOUNT,
            region=snapshot.context.region,
            properties={"document": policy.properties["document"]},
            observed_at=OBSERVED_AT,
        )
        snapshot.collector_results[0].resources.append(second)
        snapshot.collector_results[0].relationships.append(Relationship(
            source_id=principal.id,
            target_id=second.id,
            relationship_type="INLINE_POLICY",
            account_id=ACCOUNT,
            region=snapshot.context.region,
            observed_at=OBSERVED_AT,
        ))
        result = CapabilityResolver().resolve(snapshot)
        self.assertEqual(len(result.capabilities), 1)
        self.assertEqual(result.capabilities[0].source_policy_ids, sorted([policy.id, second.id]))

    def test_capability_id_is_stable_across_snapshot_ids(self):
        first, _, _ = snapshot_for({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"})
        second, _, _ = snapshot_for({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"})
        second.context.session_id = "another-snapshot"
        first_capability = CapabilityResolver().resolve(first).capabilities[0]
        second_capability = CapabilityResolver().resolve(second).capabilities[0]
        self.assertEqual(first_capability.id, second_capability.id)
        self.assertNotEqual(first_capability.source_snapshot_ids, second_capability.source_snapshot_ids)

    def test_resolution_round_trip_and_no_aws_dependency(self):
        snapshot, _, _ = snapshot_for({"Effect": "Allow", "Action": "s3:*", "Resource": "*"})
        result = CapabilityResolver().resolve(snapshot)
        payload = result.to_dict()
        restored = Capability.from_dict(payload["capabilities"][0])
        self.assertEqual(restored.to_dict(), payload["capabilities"][0])
        source = inspect.getsource(__import__("core.capability_resolver", fromlist=["CapabilityResolver"]))
        self.assertNotIn("boto3", source)
        self.assertNotIn("botocore", source)

    def test_resource_pattern_treats_brackets_as_literal_characters(self):
        snapshot, _, _ = snapshot_for({
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::target/data[1]/*",
        })
        capability = CapabilityResolver().resolve(snapshot).capabilities[0]
        self.assertTrue(capability_matches_resource(
            capability, "arn:aws:s3:::target/data[1]/file.txt"
        ))
        self.assertFalse(capability_matches_resource(
            capability, "arn:aws:s3:::target/data1/file.txt"
        ))

    def test_wildcard_bucket_pattern_resolves_only_matching_bucket(self):
        snapshot, _, _ = snapshot_for({
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::team-*/private/*",
        })
        capability = CapabilityResolver().resolve(snapshot).capabilities[0]
        self.assertTrue(capability_matches_resource(
            capability, "arn:aws:s3:::team-prod", resource_type="S3Bucket"
        ))
        self.assertFalse(capability_matches_resource(
            capability, "arn:aws:s3:::customer-prod", resource_type="S3Bucket"
        ))


if __name__ == "__main__":
    unittest.main()
