import unittest
from pathlib import Path

from collectors.detection import DetectionCollector
from core.inventory import InventorySnapshot
from core.runtime import ScanContext
from rules.detection import (
    CloudTrailManagementEventsIncompleteRule,
    CloudTrailNoActiveTrailRule,
    CloudTrailNoCompliantMultiRegionTrailRule,
    GuardDutyDetectorDisabledRule,
    GuardDutyNoDetectorRule,
)
from rules.engine import RuleEngine
from tests.fixture_aws import FixtureSession


FIXTURES = Path(__file__).resolve().parent / "fixtures" / "m03"


def collect(name):
    context = ScanContext.offline()
    context.account_id = "123456789012"
    session = FixtureSession.from_file(FIXTURES / name)
    result = DetectionCollector(session, context).collect()
    return InventorySnapshot(context, [result])


def active_noncompliant_snapshot():
    snapshot = collect("detection_misconfigured.json")
    trail = next(item for item in snapshot.resources if item.resource_type == "CloudTrailTrail")
    trail.properties["status"] = {"IsLogging": True}
    return snapshot


def ids(result):
    return {item["rule_id"] for item in result.findings}


class DetectionRuleTests(unittest.TestCase):
    def test_no_active_trail_positive_and_active_trail_negative(self):
        rule = CloudTrailNoActiveTrailRule()
        positive = collect("detection_misconfigured.json")
        negative = collect("detection_normal.json")
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(positive)), {"CLOUDTRAIL_NO_ACTIVE_TRAIL"})
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(negative)), set())

    def test_no_compliant_multi_region_positive_and_compliant_negative(self):
        rule = CloudTrailNoCompliantMultiRegionTrailRule()
        positive = active_noncompliant_snapshot()
        negative = collect("detection_normal.json")
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(positive)), {"CLOUDTRAIL_NO_COMPLIANT_MULTI_REGION_TRAIL"})
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(negative)), set())

    def test_management_events_incomplete_positive_and_complete_negative(self):
        rule = CloudTrailManagementEventsIncompleteRule()
        positive = active_noncompliant_snapshot()
        negative = collect("detection_normal.json")
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(positive)), {"CLOUDTRAIL_MANAGEMENT_EVENTS_INCOMPLETE"})
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(negative)), set())

    def test_no_detector_positive_and_detector_present_negative(self):
        rule = GuardDutyNoDetectorRule()
        positive = collect("detection_normal.json")
        positive.collector_results[0].resources = [
            item for item in positive.collector_results[0].resources
            if item.resource_type != "GuardDutyDetector"
        ]
        configuration = next(
            item for item in positive.resources if item.resource_type == "GuardDutyConfiguration"
        )
        configuration.properties["detector_count"] = 0
        negative = collect("detection_normal.json")
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(positive)), {"GUARDDUTY_NO_DETECTOR"})
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(negative)), set())

    def test_disabled_detector_positive_and_enabled_negative(self):
        rule = GuardDutyDetectorDisabledRule()
        positive = collect("detection_misconfigured.json")
        negative = collect("detection_normal.json")
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(positive)), {"GUARDDUTY_DETECTOR_DISABLED"})
        self.assertEqual(ids(RuleEngine((rule,)).evaluate(negative)), set())

    def test_access_denied_is_skipped_not_converted_to_detection_gap(self):
        snapshot = collect("detection_access_denied.json")
        relationships_before = list(snapshot.relationships_as_dicts())
        result = RuleEngine((
            CloudTrailNoActiveTrailRule(),
            CloudTrailNoCompliantMultiRegionTrailRule(),
            CloudTrailManagementEventsIncompleteRule(),
            GuardDutyNoDetectorRule(),
            GuardDutyDetectorDisabledRule(),
        )).evaluate(snapshot)
        self.assertEqual(result.findings, [])
        self.assertEqual(
            {item.rule_id for item in result.evaluations if item.status == "SKIPPED"},
            {"CLOUDTRAIL_MANAGEMENT_EVENTS_INCOMPLETE", "GUARDDUTY_DETECTOR_DISABLED"},
        )
        self.assertEqual(snapshot.relationships_as_dicts(), relationships_before)

    def test_no_active_trail_does_not_duplicate_secondary_cloudtrail_causes(self):
        snapshot = collect("detection_misconfigured.json")
        result = RuleEngine((
            CloudTrailNoActiveTrailRule(),
            CloudTrailNoCompliantMultiRegionTrailRule(),
            CloudTrailManagementEventsIncompleteRule(),
        )).evaluate(snapshot)
        self.assertEqual(ids(result), {"CLOUDTRAIL_NO_ACTIVE_TRAIL"})


if __name__ == "__main__":
    unittest.main()
