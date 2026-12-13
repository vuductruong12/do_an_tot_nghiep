import io
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import patch

import main as cli
from core.config import SessionConfig, ask_session_config
from core.runtime import ScanContext


ACCESS = "ASIA" + "A" * 16
SECRET = "s" * 40
TOKEN = "temporary-session-token-for-test"


class ManualSessionInputTests(unittest.TestCase):
    def read_config(self, secrets, access=ACCESS):
        output = io.StringIO()
        with patch("core.config.input", side_effect=["", "3", access]), patch(
            "core.config.getpass", side_effect=secrets
        ), redirect_stdout(output):
            config = ask_session_config()
        return config, output.getvalue()

    def test_empty_or_short_secret_and_missing_temporary_token_are_reprompted(self):
        config, output = self.read_config(["", "short", SECRET, "", TOKEN])
        self.assertEqual(config.secret_key, SECRET)
        self.assertEqual(config.session_token, TOKEN)
        self.assertIn("40", output)
        self.assertIn("Session Token", output)
        self.assertNotIn(SECRET, output)
        self.assertNotIn(TOKEN, output)

    def test_quotes_and_paste_control_characters_are_rejected_without_echo(self):
        config, output = self.read_config([
            SECRET, '"' + TOKEN + '"', "\x16" + TOKEN, TOKEN
        ])
        self.assertEqual(config.session_token, TOKEN)
        self.assertNotIn(TOKEN, output)
        self.assertNotIn("\x16", output)

    def test_long_term_access_key_can_omit_session_token(self):
        config, _ = self.read_config([SECRET, ""], access="AKIA" + "A" * 16)
        self.assertIsNone(config.session_token)

    def test_failed_identity_never_starts_collectors_and_redacts_credentials(self):
        config = SessionConfig(
            credential_mode="manual", access_key=ACCESS,
            secret_key=SECRET, session_token=TOKEN,
        )
        context = ScanContext.offline()
        issue = SimpleNamespace(
            service="STS", operation="GetCallerIdentity",
            error_code="ResponseParserError", message=f"failed {SECRET} {TOKEN}",
        )
        output = io.StringIO()
        with patch("main.ask_session_config", return_value=config), patch(
            "main.create_boto3_session"
        ), patch("main.create_scan_context", return_value=(context, [issue])), patch(
            "main.CollectionRulePipeline"
        ) as pipeline, patch("builtins.input", return_value="q"), redirect_stdout(output):
            cli.main()
        pipeline.assert_not_called()
        self.assertIn("ResponseParserError", output.getvalue())
        self.assertNotIn(SECRET, output.getvalue())
        self.assertNotIn(TOKEN, output.getvalue())

    def test_manual_identity_can_be_retried_before_collecting(self):
        config = SessionConfig(credential_mode="manual", access_key=ACCESS, secret_key=SECRET, session_token=TOKEN)
        failed = ScanContext.offline()
        success = ScanContext.offline()
        success.account_id = "123456789012"
        snapshot = SimpleNamespace(resources=[], relationships=[], status=SimpleNamespace(value="SUCCESS"))
        with patch("main.ask_session_config", return_value=config) as ask, patch(
            "main.create_boto3_session"
        ), patch("main.create_scan_context", side_effect=[(failed, []), (success, [])]), patch(
            "main.CollectionRulePipeline"
        ) as pipeline, patch("builtins.input", return_value=""), patch(
            "main.get_user_choice", return_value=7
        ), redirect_stdout(io.StringIO()):
            pipeline.return_value.collect.return_value = snapshot
            cli.main()
        self.assertEqual(ask.call_count, 2)
        pipeline.assert_called_once()
        self.assertIs(pipeline.call_args.args[1], success)
        pipeline.return_value.collect.assert_called_once()


if __name__ == "__main__":
    unittest.main()
