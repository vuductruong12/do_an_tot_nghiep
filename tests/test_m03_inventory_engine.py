import json
import unittest
from datetime import datetime, timezone
from pathlib import Path

from collectors.engine import InventoryCollectorEngine
from collectors.base import json_safe
from core.inventory import CollectorResult
from core.runtime import ScanContext, ScanStatus
from core.schemas import Resource
from tests.fixture_aws import FixtureSession


FIXTURES = Path(__file__).resolve().parent / "fixtures" / "m03"


def combined_fixture(scenario):
    names = [
        f"ec2_sg_{scenario}.json",
        f"iam_{scenario}.json",
        f"s3_{scenario}.json",
        f"detection_{scenario}.json",
    ]
    services = {}
    for name in names:
        with (FIXTURES / name).open("r", encoding="utf-8") as handle:
            services.update(json.load(handle)["services"])
    return {"scenario": f"combined_{scenario}", "services": services}


def context():
    value = ScanContext.offline()
    value.account_id = "123456789012"
    return value


class InventoryEngineTests(unittest.TestCase):
    def test_botocore_datetime_values_are_normalized_for_json(self):
        payload = json_safe({
            "LatestDeliveryTime": datetime(2026, 9, 5, 10, 0, tzinfo=timezone.utc),
            "ResponseMetadata": {"RequestId": "not-in-inventory"},
        })
        self.assertEqual(payload, {"LatestDeliveryTime": "2026-09-05T10:00:00Z"})
        json.dumps(payload)

    def test_all_collectors_build_one_reusable_snapshot(self):
        scan_context = context()
        session = FixtureSession(combined_fixture("normal"))

        snapshot = InventoryCollectorEngine(session, scan_context).collect_all()

        self.assertEqual(snapshot.status, ScanStatus.SUCCESS)
        self.assertEqual([item.collector for item in snapshot.collector_results], ["ec2_sg", "iam", "s3", "detection"])
        self.assertGreater(len(snapshot.resources), 10)
        self.assertGreater(len(snapshot.relationships), 5)
        snapshot.validate_references()
        json.dumps(snapshot.resources_as_dicts())
        json.dumps(snapshot.relationships_as_dicts())
        for resource in snapshot.resources:
            self.assertNotIn("severity", resource.to_dict())

    def test_duplicate_instance_profile_is_merged_by_stable_id(self):
        scan_context = context()
        snapshot = InventoryCollectorEngine(
            FixtureSession(combined_fixture("normal")), scan_context
        ).collect_all()

        profiles = [item for item in snapshot.resources if item.resource_type == "IAMInstanceProfile"]
        self.assertEqual(len(profiles), 1)
        self.assertEqual(profiles[0].resource_id, "web-profile")
        self.assertEqual(profiles[0].properties["path"], "/")

    def test_unexpected_collector_failure_does_not_remove_successful_result(self):
        class GoodCollector:
            name = "good"

            def __init__(self, session, scan_context):
                self.context = scan_context

            def collect(self):
                return CollectorResult(
                    collector=self.name,
                    resources=[Resource(
                        resource_type="TestResource",
                        resource_id="retained",
                        resource_arn=None,
                        account_id=self.context.account_id,
                        region=self.context.region,
                    )],
                    attempted_operations=1,
                    successful_operations=1,
                )

        class BrokenCollector:
            name = "broken"

            def __init__(self, session, scan_context):
                pass

            def collect(self):
                raise RuntimeError("unexpected collector error")

        scan_context = context()
        snapshot = InventoryCollectorEngine(
            FixtureSession({"services": {}}),
            scan_context,
            collector_types=(GoodCollector, BrokenCollector),
        ).collect_all()

        self.assertEqual(snapshot.status, ScanStatus.PARTIAL)
        self.assertEqual(len(snapshot.resources), 1)
        self.assertEqual(snapshot.resources[0].resource_id, "retained")
        self.assertEqual(snapshot.issues[0].message, "unexpected collector error")


if __name__ == "__main__":
    unittest.main()
