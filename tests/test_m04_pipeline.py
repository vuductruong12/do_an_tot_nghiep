import json
import unittest
from pathlib import Path

from core.pipeline import CollectionRulePipeline
from core.runtime import ScanContext, ScanStatus
from core.schemas import Finding
from rules.base import BaseRule
from rules.engine import RuleEngine
from rules.network import NETWORK_RULES
from tests.fixture_aws import FixtureSession


FIXTURES = Path(__file__).resolve().parent / "fixtures" / "m03"
PROJECT_ROOT = Path(__file__).resolve().parents[1]


def combined_fixture(scenario):
    services = {}
    for name in (
        f"ec2_sg_{scenario}.json",
        f"iam_{scenario}.json",
        f"s3_{scenario}.json",
        f"detection_{scenario}.json",
    ):
        with (FIXTURES / name).open("r", encoding="utf-8") as handle:
            services.update(json.load(handle)["services"])
    return {"scenario": f"combined_{scenario}", "services": services}


def context():
    value = ScanContext.offline()
    value.account_id = "123456789012"
    return value


class M04PipelineTests(unittest.TestCase):
    def test_rule_groups_reuse_one_snapshot_without_more_aws_calls(self):
        session = FixtureSession(combined_fixture("normal"))
        pipeline = CollectionRulePipeline(session, context())

        network_run = pipeline.evaluate(NETWORK_RULES)
        calls_after_collection = list(session.call_log)
        full_run = pipeline.evaluate()

        self.assertIs(network_run.snapshot, full_run.snapshot)
        self.assertEqual(session.call_log, calls_after_collection)
        self.assertEqual(len(full_run.rule_result.evaluations), 19)
        self.assertEqual(full_run.status, ScanStatus.SUCCESS)

    def test_misconfigured_inventory_produces_expected_nonduplicate_findings(self):
        session = FixtureSession(combined_fixture("misconfigured"))
        run = CollectionRulePipeline(session, context()).evaluate()

        actual = [item["rule_id"] for item in run.findings]
        self.assertEqual(len(actual), len({item["id"] for item in run.findings}))
        self.assertEqual(
            set(actual),
            {
                "SG_OPEN_ALL_WORLD",
                "EC2_PUBLIC_NETWORK_PATH",
                "EC2_IMDSV1_ALLOWED",
                "IAM_POLICY_ALLOW_ALL",
                "S3_PUBLIC_READ",
                "S3_BLOCK_PUBLIC_ACCESS_INCOMPLETE",
                "CLOUDTRAIL_NO_ACTIVE_TRAIL",
                "GUARDDUTY_DETECTOR_DISABLED",
            },
        )
        self.assertEqual(actual.count("IAM_POLICY_ALLOW_ALL"), 2)
        for finding in run.findings:
            Finding.from_dict(finding)
            self.assertTrue(finding["evidence"])

    def test_rule_modules_do_not_import_aws_sdk(self):
        for path in (PROJECT_ROOT / "rules").glob("*.py"):
            source = path.read_text(encoding="utf-8").lower()
            self.assertNotIn("import boto3", source, path.name)
            self.assertNotIn("from boto3", source, path.name)
            self.assertNotIn("botocore", source, path.name)

    def test_rule_failure_is_visible_and_does_not_crash_engine(self):
        class BrokenRule(BaseRule):
            rule_id = "BROKEN_TEST_RULE"

            def evaluate(self, rule_context):
                raise RuntimeError("simulated rule failure")

        pipeline = CollectionRulePipeline(
            FixtureSession(combined_fixture("normal")), context()
        )
        snapshot = pipeline.collect()
        result = RuleEngine((BrokenRule(),)).evaluate(snapshot)

        self.assertEqual(result.findings, [])
        self.assertEqual(result.evaluations[0].status, "FAILED")
        self.assertEqual(result.issues[0].stage, "rule_evaluation")
        self.assertEqual(result.issues[0].message, "simulated rule failure")


if __name__ == "__main__":
    unittest.main()
