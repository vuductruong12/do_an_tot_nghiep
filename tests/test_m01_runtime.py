import json
import tempfile
import unittest
from pathlib import Path
from types import ModuleType

from botocore.exceptions import ClientError

from core.aws_client import AWS_READ_CLIENT_CONFIG
from core.config import SessionConfig, create_scan_context
from core.finding import build_finding
from core.reporter import save_html
from core.runtime import ScanContext, ScanStatus, sanitize_error_message
from core.scanner import ScannerEngine


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class FakeSession:
    def __init__(self):
        self.client_calls = []

    def client(self, service_name, **kwargs):
        self.client_calls.append(service_name)
        return object()


class IdentityClient:
    def get_caller_identity(self):
        return {
            "Account": "123456789012",
            "Arn": "arn:aws:iam::123456789012:user/tester",
            "UserId": "AIDAEXAMPLE",
        }


class IdentitySession:
    def client(self, service_name, **kwargs):
        if service_name != "sts":
            raise AssertionError("Only STS is expected")
        return IdentityClient()


class FailingIdentitySession:
    def client(self, service_name, **kwargs):
        raise RuntimeError("cannot contact STS with AKIAABCDEFGHIJKLMNOP")


def make_plugin(name, result=None, error=None):
    module = ModuleType(name)

    def run():
        if error:
            raise error
        return result if result is not None else []

    module.run = run
    return module


class M01RuntimeTests(unittest.TestCase):
    def test_registry_loads_only_declared_plugins_with_one_shared_session(self):
        session = FakeSession()
        scanner = ScannerEngine(
            PROJECT_ROOT / "plugins",
            session,
            ScanContext.offline(),
        )

        scanner.load_plugins()

        self.assertEqual(
            scanner.get_plugin_names(),
            ["iam", "s3", "sg", "cloudtrail", "guardduty"],
        )
        self.assertEqual(session.client_calls, ["iam", "s3", "ec2", "cloudtrail", "guardduty"])
        self.assertEqual(scanner.load_failures, {})

    def test_plugin_failure_produces_partial_scan_and_visible_issue(self):
        context = ScanContext.offline()
        scanner = ScannerEngine(PROJECT_ROOT / "plugins", FakeSession(), context)
        finding = build_finding(
            rule_id="TEST_FINDING",
            title="Synthetic finding",
            service="TEST",
            resource_type="SyntheticResource",
            resource_id="synthetic-1",
            severity="LOW",
            description="Synthetic finding for runtime isolation test.",
        )
        scanner.discovered_plugin_names = ["good", "broken"]
        scanner.plugins = {
            "good": make_plugin("good", [finding]),
            "broken": make_plugin("broken", error=RuntimeError("simulated API failure")),
        }

        result = scanner.run_all()

        self.assertEqual(result.status, ScanStatus.PARTIAL)
        self.assertFalse(result.coverage_complete)
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(len(result.issues), 1)
        self.assertEqual(result.issues[0].plugin, "broken")
        self.assertEqual(result.plugin_results[1].status, ScanStatus.FAILED)

    def test_single_plugin_scan_marks_others_not_run_without_reducing_coverage(self):
        scanner = ScannerEngine(PROJECT_ROOT / "plugins", FakeSession(), ScanContext.offline())
        scanner.discovered_plugin_names = ["chosen", "other"]
        scanner.plugins = {
            "chosen": make_plugin("chosen", []),
            "other": make_plugin("other", error=AssertionError("must not run")),
        }

        result = scanner.run_plugin("chosen")

        self.assertEqual(result.status, ScanStatus.SUCCESS)
        self.assertTrue(result.coverage_complete)
        self.assertEqual(result.plugin_results[0].status, ScanStatus.SUCCESS)
        self.assertEqual(result.plugin_results[1].status, ScanStatus.NOT_RUN)

    def test_context_resolves_identity_once(self):
        config = SessionConfig(region="ap-southeast-1")

        context, issues = create_scan_context(IdentitySession(), config)

        self.assertEqual(context.account_id, "123456789012")
        self.assertEqual(context.credential_source, "boto3-default-chain")
        self.assertEqual(issues, [])

    def test_context_failure_is_recorded_and_secret_is_redacted(self):
        config = SessionConfig(region="ap-southeast-1")

        context, issues = create_scan_context(FailingIdentitySession(), config)

        self.assertIsNone(context.account_id)
        self.assertEqual(len(issues), 1)
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP", issues[0].message)
        self.assertIn("REDACTED", issues[0].message)

    def test_partial_html_never_claims_account_is_safe(self):
        scanner = ScannerEngine(PROJECT_ROOT / "plugins", FakeSession(), ScanContext.offline())
        scanner.discovered_plugin_names = ["broken"]
        scanner.plugins = {"broken": make_plugin("broken", error=RuntimeError("denied"))}
        result = scanner.run_all()

        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "report.html"
            save_html(
                result.findings,
                filename=output,
                scan_manifest=result.manifest(),
                scan_issues=result.issues_as_dicts(),
            )
            html = output.read_text(encoding="utf-8")

        self.assertIn("Scan không đầy đủ", html)
        self.assertIn("Không thể kết luận", html)
        self.assertNotIn("Hệ thống của bạn đang an toàn", html)

    def test_manifest_is_json_serializable(self):
        scanner = ScannerEngine(PROJECT_ROOT / "plugins", FakeSession(), ScanContext.offline())
        scanner.discovered_plugin_names = ["clean"]
        scanner.plugins = {"clean": make_plugin("clean", [])}

        manifest = scanner.run_all().manifest()

        encoded = json.dumps(manifest)
        self.assertIn('"status": "SUCCESS"', encoded)

    def test_access_key_sanitizer(self):
        message = "bad key ASIAABCDEFGHIJKLMNOP in request"
        self.assertNotIn("ASIAABCDEFGHIJKLMNOP", sanitize_error_message(message))

    def test_access_denied_is_exposed_as_scan_issue(self):
        error = ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "not authorized"}},
            "ListUsers",
        )
        scanner = ScannerEngine(PROJECT_ROOT / "plugins", FakeSession(), ScanContext.offline())
        scanner.discovered_plugin_names = ["iam"]
        scanner.plugins = {"iam": make_plugin("iam", error=error)}

        result = scanner.run_all()

        self.assertEqual(result.status, ScanStatus.FAILED)
        self.assertEqual(result.issues[0].error_code, "AccessDenied")
        self.assertEqual(result.issues[0].message, "not authorized")

    def test_read_clients_use_standard_retry_policy(self):
        retries = AWS_READ_CLIENT_CONFIG.retries
        self.assertEqual(retries["mode"], "standard")
        self.assertEqual(retries["max_attempts"], 5)


if __name__ == "__main__":
    unittest.main()
