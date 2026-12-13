import unittest
from pathlib import Path

from collectors.detection import DetectionCollector
from core.inventory import InventorySnapshot
from core.runtime import ScanContext, ScanStatus
from tests.fixture_aws import FixtureSession


FIXTURES = Path(__file__).resolve().parent / "fixtures" / "m03"


def collect(name):
    context = ScanContext.offline()
    context.account_id = "123456789012"
    session = FixtureSession.from_file(FIXTURES / name)
    result = DetectionCollector(session, context).collect()
    snapshot = InventorySnapshot(context, [result])
    snapshot.validate_references()
    return session, result, snapshot


class DetectionCollectorTests(unittest.TestCase):
    def test_normal_fixture_collects_paginated_trails_and_detector_details(self):
        session, result, _ = collect("detection_normal.json")

        self.assertEqual(result.status, ScanStatus.SUCCESS)
        trails = [item for item in result.resources if item.resource_type == "CloudTrailTrail"]
        detectors = [item for item in result.resources if item.resource_type == "GuardDutyDetector"]
        self.assertEqual(len(trails), 2)
        self.assertEqual({item.region for item in trails}, {"ap-southeast-1", "us-east-1"})
        self.assertEqual(detectors[0].properties["status"], "ENABLED")
        self.assertEqual(detectors[0].properties["features"][0]["Status"], "ENABLED")
        self.assertEqual(len([item for item in session.call_log if item["operation"] == "list_trails"]), 1)
        describe_call = next(
            item for item in session.call_log if item["operation"] == "describe_trails"
        )
        self.assertEqual(describe_call["kwargs"], {"includeShadowTrails": True})
        self.assertEqual(len([item for item in session.call_log if item["operation"] == "list_detectors"]), 1)

    def test_misconfigured_fixture_preserves_detection_gap_inputs(self):
        _, result, _ = collect("detection_misconfigured.json")

        self.assertEqual(result.status, ScanStatus.SUCCESS)
        trail = next(item for item in result.resources if item.resource_type == "CloudTrailTrail")
        detector = next(item for item in result.resources if item.resource_type == "GuardDutyDetector")
        self.assertFalse(trail.properties["is_multi_region_trail"])
        self.assertFalse(trail.properties["log_file_validation_enabled"])
        self.assertFalse(trail.properties["status"]["IsLogging"])
        self.assertFalse(trail.properties["event_selectors"][0]["IncludeManagementEvents"])
        self.assertEqual(detector.properties["status"], "DISABLED")

    def test_access_denied_keeps_known_trail_and_detector_identity(self):
        _, result, _ = collect("detection_access_denied.json")

        self.assertEqual(result.status, ScanStatus.PARTIAL)
        self.assertEqual(len(result.resources), 4)
        self.assertEqual(
            {item.resource_type for item in result.resources},
            {
                "CloudTrailConfiguration",
                "CloudTrailTrail",
                "GuardDutyConfiguration",
                "GuardDutyDetector",
            },
        )
        self.assertEqual({issue.error_code for issue in result.issues}, {"AccessDenied"})
        self.assertEqual(
            {issue.operation for issue in result.issues},
            {"get_event_selectors", "get_detector"},
        )
        detector = next(item for item in result.resources if item.resource_type == "GuardDutyDetector")
        self.assertFalse(detector.properties["details_available"])

    def test_collector_does_not_create_findings_or_severity(self):
        _, result, _ = collect("detection_misconfigured.json")
        for resource in result.resources:
            payload = resource.to_dict()
            self.assertNotIn("severity", payload)
            self.assertNotIn("rule_id", payload)


if __name__ == "__main__":
    unittest.main()
