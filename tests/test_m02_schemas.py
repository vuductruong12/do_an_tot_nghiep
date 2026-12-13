import json
import unittest
import warnings
from pathlib import Path
from types import ModuleType

from core.finding import LegacyFindingWarning, build_finding, normalize_finding
from core.runtime import ScanContext, ScanStatus
from core.scanner import ScannerEngine
from core.schemas import (
    SCHEMA_VERSION,
    AttackPath,
    Finding,
    Relationship,
    Remediation,
    Resource,
    ScanIssue,
    SchemaValidationError,
)
from plugins import cloudtrail, guardduty, iam, s3, sg


PROJECT_ROOT = Path(__file__).resolve().parents[1]
UTC_1 = "2026-09-05T10:00:00Z"
UTC_2 = "2026-09-05T11:00:00Z"


def sample_remediation(observed_at=UTC_1):
    return Remediation(
        title="Restrict SSH",
        description="Remove the public SSH rule.",
        priority="HIGH",
        actions=["Replace 0.0.0.0/0 with an approved CIDR."],
        references=["https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html"],
        observed_at=observed_at,
    )


def sample_finding(observed_at=UTC_1):
    return Finding(
        rule_id="SG_OPEN_SSH_WORLD",
        rule_version="1.0.0",
        title="SSH is open to the Internet",
        service="EC2",
        resource_type="SecurityGroup",
        resource_id="sg-0123456789",
        resource_arn=None,
        account_id="123456789012",
        region="ap-southeast-1",
        severity="CRITICAL",
        category="NETWORK_EXPOSURE",
        confidence="HIGH",
        description="TCP port 22 accepts IPv4 traffic from 0.0.0.0/0.",
        evidence={"cidr": "0.0.0.0/0", "port": 22},
        related_resources=["resource-instance-1"],
        assumptions=[],
        remediation=sample_remediation(observed_at),
        references=["https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html"],
        tags=["entry"],
        attack_effect="internet_to_ec2",
        resource_name="web-sg",
        observed_at=observed_at,
    )


class DummySession:
    pass


class FakeEC2Client:
    def describe_security_groups(self):
        return {
            "SecurityGroups": [
                {
                    "GroupId": "sg-0123456789",
                    "GroupName": "web-sg",
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 22,
                            "ToPort": 22,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        }
                    ],
                }
            ]
        }


class FakeEC2Session:
    def client(self, service_name, **kwargs):
        if service_name != "ec2":
            raise AssertionError("Only EC2 is expected")
        return FakeEC2Client()


class ExistingPluginClient(FakeEC2Client):
    def list_users(self):
        return {"Users": [{"UserName": "legacy-user"}]}

    def list_mfa_devices(self, **kwargs):
        return {"MFADevices": []}

    def list_policies(self, **kwargs):
        return {"Policies": []}

    def list_buckets(self):
        return {"Buckets": [{"Name": "schema-fixture-bucket"}]}

    def get_bucket_policy_status(self, **kwargs):
        return {"PolicyStatus": {"IsPublic": False}}

    def get_bucket_versioning(self, **kwargs):
        return {}

    def list_trails(self):
        return {"Trails": []}

    def list_detectors(self):
        return {"DetectorIds": []}


class ExistingPluginSession:
    def __init__(self):
        self.client_instance = ExistingPluginClient()

    def client(self, service_name, **kwargs):
        return self.client_instance


class M02SchemaTests(unittest.TestCase):
    def test_finding_id_is_stable_across_scan_times(self):
        first = sample_finding(UTC_1)
        second = sample_finding(UTC_2)
        self.assertEqual(first.id, second.id)
        self.assertNotEqual(first.observed_at, second.observed_at)

    def test_finding_json_round_trip_has_no_data_loss(self):
        original = sample_finding().to_dict()
        decoded = json.loads(json.dumps(original, ensure_ascii=False))
        restored = Finding.from_dict(decoded).to_dict()
        self.assertEqual(restored, original)

    def test_resource_round_trip_and_stable_id(self):
        first = Resource(
            resource_type="EC2Instance",
            resource_id="i-0123456789",
            resource_arn="arn:aws:ec2:ap-southeast-1:123456789012:instance/i-0123456789",
            account_id="123456789012",
            region="ap-southeast-1",
            name="web-01",
            properties={"state": "running"},
            tags={"Environment": "lab"},
            observed_at=UTC_1,
        )
        second_payload = first.to_dict()
        second_payload["observed_at"] = UTC_2
        second = Resource.from_dict(second_payload)
        self.assertEqual(first.id, second.id)
        self.assertEqual(Resource.from_dict(first.to_dict()).to_dict(), first.to_dict())

    def test_relationship_round_trip_and_stable_id(self):
        first = Relationship(
            source_id="resource-sg",
            target_id="resource-ec2",
            relationship_type="ATTACHED_TO",
            account_id="123456789012",
            region="ap-southeast-1",
            confidence="HIGH",
            evidence={"network_interface_id": "eni-123"},
            finding_ids=[sample_finding().id],
            observed_at=UTC_1,
        )
        second_payload = first.to_dict()
        second_payload["observed_at"] = UTC_2
        second = Relationship.from_dict(second_payload)
        self.assertEqual(first.id, second.id)
        self.assertEqual(Relationship.from_dict(first.to_dict()).to_dict(), first.to_dict())

    def test_attack_path_round_trip_and_structure_validation(self):
        path = AttackPath(
            title="Internet to S3 through EC2 role",
            entry_resource_id="resource-internet",
            target_resource_id="resource-s3",
            account_id="123456789012",
            region="ap-southeast-1",
            node_ids=["resource-internet", "resource-ec2", "resource-role", "resource-s3"],
            relationship_ids=["rel-1", "rel-2", "rel-3"],
            finding_ids=["finding-1"],
            status="POTENTIAL",
            confidence="MEDIUM",
            assumptions=["workload_compromised"],
            evidence={"fixture": "AP-003"},
            references=["thesis:section-2.4"],
            observed_at=UTC_1,
        )
        self.assertEqual(AttackPath.from_dict(path.to_dict()).to_dict(), path.to_dict())

        with self.assertRaisesRegex(SchemaValidationError, r"len\(node_ids\) - 1"):
            AttackPath(
                title="Broken path",
                entry_resource_id="a",
                target_resource_id="b",
                account_id="123456789012",
                region="ap-southeast-1",
                node_ids=["a", "b"],
                relationship_ids=[],
                finding_ids=[],
                status="POTENTIAL",
                confidence="LOW",
                observed_at=UTC_1,
            )

    def test_remediation_round_trip(self):
        remediation = sample_remediation()
        self.assertEqual(Remediation.from_dict(remediation.to_dict()).to_dict(), remediation.to_dict())

    def test_scan_issue_round_trip_and_stable_id(self):
        first = ScanIssue(
            level="ERROR",
            stage="plugin_run",
            message="not authorized",
            plugin="iam",
            service="IAM",
            operation="ListUsers",
            error_code="AccessDenied",
            observed_at=UTC_1,
        )
        second_payload = first.to_dict()
        second_payload["observed_at"] = UTC_2
        second = ScanIssue.from_dict(second_payload)
        self.assertEqual(first.id, second.id)
        self.assertEqual(ScanIssue.from_dict(first.to_dict()).to_dict(), first.to_dict())

    def test_invalid_enum_timestamp_and_unknown_field_are_rejected(self):
        payload = sample_finding().to_dict()
        payload["severity"] = "EXTREME"
        with self.assertRaisesRegex(SchemaValidationError, "severity must be one of"):
            Finding.from_dict(payload)

        payload = sample_finding().to_dict()
        payload["observed_at"] = "2026-09-05 10:00:00"
        with self.assertRaisesRegex(SchemaValidationError, "UTC timestamp"):
            Finding.from_dict(payload)

        payload = sample_finding().to_dict()
        payload["unexpected"] = True
        with self.assertRaisesRegex(SchemaValidationError, "unknown fields: unexpected"):
            Finding.from_dict(payload)

    def test_build_finding_normalizes_category_and_adds_required_fields(self):
        finding = build_finding(
            rule_id="S3_BUCKET_PUBLIC",
            title="Bucket is public",
            service="s3",
            resource_type="S3Bucket",
            resource_id="example-bucket",
            account_id="123456789012",
            region="ap-southeast-1",
            severity="critical",
            category="data_exposure",
            confidence="high",
            description="Bucket policy is public.",
            evidence={"is_public": True},
            remediation="Enable S3 Block Public Access.",
            references=["https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html"],
            observed_at=UTC_1,
        )
        self.assertEqual(finding["schema_version"], SCHEMA_VERSION)
        self.assertEqual(finding["category"], "DATA_EXPOSURE")
        self.assertEqual(finding["severity"], "CRITICAL")
        self.assertEqual(finding["confidence"], "HIGH")
        self.assertIsInstance(finding["remediation"], dict)
        self.assertTrue(finding["id"].startswith("finding-"))

        with self.assertRaisesRegex(SchemaValidationError, "severity must be one of"):
            build_finding(
                rule_id="INVALID_SEVERITY",
                title="Invalid severity",
                service="TEST",
                resource_type="TestResource",
                resource_id="test-1",
                severity="urgent",
                category="TOOLING",
                description="This payload must be rejected.",
                observed_at=UTC_1,
            )

    def test_existing_security_group_plugin_emits_schema_1_findings(self):
        context = ScanContext.offline()
        context.account_id = "123456789012"
        sg.init(FakeEC2Session(), context)

        first = sg.run()
        second = sg.run()

        self.assertEqual(len(first), 2)
        self.assertEqual([item["id"] for item in first], [item["id"] for item in second])
        for finding in first:
            restored = Finding.from_dict(finding)
            self.assertEqual(restored.schema_version, SCHEMA_VERSION)
            self.assertEqual(restored.account_id, "123456789012")
            self.assertTrue(restored.observed_at.endswith("Z"))

    def test_all_existing_plugins_emit_valid_schema(self):
        context = ScanContext.offline()
        context.account_id = "123456789012"
        session = ExistingPluginSession()

        for plugin in (iam, s3, sg, cloudtrail, guardduty):
            with self.subTest(plugin=plugin.__name__):
                plugin.init(session, context)
                findings = plugin.run()
                self.assertTrue(findings)
                for finding in findings:
                    restored = Finding.from_dict(finding)
                    self.assertEqual(restored.schema_version, SCHEMA_VERSION)
                    self.assertEqual(restored.account_id, "123456789012")

    def test_legacy_finding_migration_is_explicit_and_stable(self):
        legacy = {
            "rule_id": "SG_OPEN_SSH_WORLD",
            "title": "Legacy SSH finding",
            "service": "EC2",
            "resource_type": "SecurityGroup",
            "resource_id": "sg-legacy",
            "severity": "critical",
            "category": "network_exposure",
            "description": "Legacy description",
            "evidence": {"port": 22},
            "remediation": "Restrict SSH.",
            "timestamp": "2026-09-05 10:00:00",
        }
        sink = []
        with warnings.catch_warnings(record=True) as captured:
            warnings.simplefilter("always")
            first = normalize_finding(
                legacy,
                default_account_id="123456789012",
                default_region="ap-southeast-1",
                warning_sink=sink,
            )
            second = normalize_finding(
                legacy,
                default_account_id="123456789012",
                default_region="ap-southeast-1",
                warning_sink=[],
            )
        self.assertTrue(captured)
        self.assertTrue(all(item.category is LegacyFindingWarning for item in captured))
        self.assertGreaterEqual(len(sink), 4)
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(first["rule_version"], "legacy-unversioned")
        self.assertEqual(first["account_id"], "123456789012")
        self.assertEqual(first["category"], "NETWORK_EXPOSURE")

    def test_legacy_finding_without_real_identity_is_rejected(self):
        legacy = {
            "rule_id": "ACCOUNT_RULE",
            "title": "No resource identity",
            "service": "TEST",
            "resource_type": "AccountSetting",
            "severity": "HIGH",
            "category": "TOOLING",
            "description": "Identity must not be invented.",
            "timestamp": UTC_1,
        }
        with self.assertRaisesRegex(SchemaValidationError, "resource_id, resource_arn, or account_id"):
            normalize_finding(legacy)

    def test_scanner_marks_legacy_migration_as_partial(self):
        module = ModuleType("legacy")
        module.run = lambda: [
            {
                "rule_id": "LEGACY_RULE",
                "title": "Legacy finding",
                "service": "TEST",
                "resource_type": "TestResource",
                "resource_id": "test-1",
                "severity": "LOW",
                "category": "tooling",
                "description": "Legacy payload.",
                "timestamp": UTC_1,
            }
        ]
        context = ScanContext.offline()
        context.account_id = "123456789012"
        scanner = ScannerEngine(PROJECT_ROOT / "plugins", DummySession(), context)
        scanner.discovered_plugin_names = ["legacy"]
        scanner.plugins = {"legacy": module}

        with warnings.catch_warnings():
            warnings.simplefilter("ignore", LegacyFindingWarning)
            result = scanner.run_all()

        self.assertEqual(result.status, ScanStatus.PARTIAL)
        self.assertEqual(len(result.findings), 1)
        self.assertTrue(result.issues)
        self.assertTrue(all(issue.error_code == "LegacyFindingMigrated" for issue in result.issues))


if __name__ == "__main__":
    unittest.main()
