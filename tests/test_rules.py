import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory

from leakwright.allowlist import Allowlist
from leakwright.cli import main
from leakwright.errors import LeakwrightError
from leakwright.rules import configure_rules, load_default_rules, load_rules
from leakwright.scanner import scan_text
from tests.support import ROOT
from tests.support import (
    aws_access_key_id,
    aws_secret_access_key,
    discord_mfa,
    discord_token,
    github_fine_grained,
    github_token,
    high_entropy_value,
    jwt,
    low_entropy_value,
    openssh_header,
    pkcs8_header,
    private_key,
    slack_token,
    stripe_live,
    stripe_restricted,
    stripe_test,
)


class RuleMatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rules = load_default_rules()

    def _ids(self, text: str) -> set[str]:
        return {finding.rule_id for finding in scan_text(text, self.rules, allow=Allowlist())}

    def test_default_rule_ids_and_entropy(self) -> None:
        ids = [rule.id for rule in self.rules]
        self.assertEqual(len(ids), len(set(ids)))
        expected = {
            "aws-access-key-id",
            "aws-secret-access-key",
            "github-token",
            "slack-token",
            "private-key",
            "generic-high-entropy",
            "jwt",
            "stripe-live-key",
            "stripe-test-key",
            "discord-token",
            "openai-api-key",
            "anthropic-api-key",
            "google-api-key",
            "gitlab-token",
            "npm-token",
            "pypi-token",
            "huggingface-token",
            "sendgrid-api-key",
            "slack-webhook",
            "discord-webhook",
            "stripe-webhook-secret",
            "azure-storage-key",
            "telegram-bot-token",
            "url-password",
            "authorization-header",
            "generic-password",
            "generic-unquoted",
        }
        self.assertEqual(set(ids), expected)
        generic = next(rule for rule in self.rules if rule.id == "generic-high-entropy")
        self.assertEqual(generic.entropy, 3.5)

    def test_each_builtin_detector(self) -> None:
        cases = {
            "aws-access-key-id": aws_access_key_id(),
            "github-token": github_token() + "\n" + github_fine_grained(),
            "slack-token": slack_token(),
            "private-key": private_key() + "\n" + openssh_header() + "\n" + pkcs8_header(),
            "jwt": jwt(),
            "stripe-live-key": stripe_live() + "\n" + stripe_restricted(),
            "stripe-test-key": stripe_test(),
            "discord-token": discord_token() + "\n" + discord_mfa(),
        }
        for rule_id, text in cases.items():
            with self.subTest(rule_id=rule_id):
                self.assertIn(rule_id, self._ids(text))

    def test_aws_secret_assignment(self) -> None:
        line = "aws_secret_access_key" + " = \"" + aws_secret_access_key() + "\""
        self.assertIn("aws-secret-access-key", self._ids(line))

    def test_generic_entropy_gate(self) -> None:
        high = "api_key" + " = \"" + high_entropy_value() + "\""
        low = "api_key" + " = \"" + low_entropy_value() + "\""
        self.assertIn("generic-high-entropy", self._ids(high))
        self.assertNotIn("generic-high-entropy", self._ids(low))

    def test_specific_rule_suppresses_overlapping_generic(self) -> None:
        line = "api_key" + " = \"" + aws_access_key_id() + "\""
        self.assertEqual(self._ids(line), {"aws-access-key-id"})

    def test_short_jwt_is_ignored(self) -> None:
        self.assertNotIn("jwt", self._ids("ey" + "J.short.sig"))

    def test_bom_rules_fixture_and_dotfile_exclude_paths(self) -> None:
        fixture = ROOT / "tests" / "fixtures" / "custom_rules.json"
        self.assertEqual(fixture.read_bytes()[:3], b"\xef\xbb\xbf")
        rules = load_rules(fixture)
        token = "MRK_" + "PROD_" + "A1" * 8
        found = scan_text("value = " + token, rules, path="app.txt")
        self.assertEqual([f.rule_id for f in found], ["fixture-marker-token"])
        self.assertEqual(scan_text("value = " + token, rules, path=".env"), [])
        self.assertEqual(len(scan_text("value = " + token, rules, path="env")), 1)
        self.assertEqual(scan_text("value = MRK_" + "(?:PROD", rules, path="app.txt"), [])

    def test_non_utf8_rules_file_raises_leakwright_error(self) -> None:
        with TemporaryDirectory() as tmp:
            bad = Path(tmp) / "rules.json"
            bad.write_bytes(b'{"rules": "\xff"}')
            with self.assertRaisesRegex(LeakwrightError, "cannot read rules file"):
                load_rules(bad)

    def test_configure_rules_rejects_non_finite_thresholds(self) -> None:
        rules = load_default_rules()
        for bad in (float("nan"), float("inf"), float("-inf"), -0.1, True, 10**400):
            with self.subTest(bad=bad), self.assertRaises(LeakwrightError):
                configure_rules(rules, entropy_threshold=bad)
        configured = configure_rules(rules, entropy_threshold=4.25)
        generic = next(rule for rule in configured if rule.id == "generic-high-entropy")
        self.assertEqual(generic.entropy, 4.25)

    def test_invalid_rule_definitions_rejected(self) -> None:
        base = {"id": "r1", "description": "Test", "regex": "x{20}", "severity": "high"}
        bad_payloads = [
            [dict(base, entropy=float("nan"))],
            [dict(base, entropy=float("inf"))],
            [dict(base, entropy=float("-inf"))],
            [dict(base, entropy=-0.5)],
            [dict(base, secret_group=-1)],
            [dict(base, secret_group=True)],
            [dict(base, mixed="yes")],
            [dict(base, keywords="x")],
            [dict(base, exclude_paths=[1])],
            [dict(base, regex="(")],
            [dict(base, severity="")],
            "not-a-dict",
        ]
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "rules.json"
            for item in bad_payloads:
                with self.subTest(item=item):
                    path.write_text(json.dumps({"rules": [item]}), encoding="utf-8")
                    with self.assertRaises(LeakwrightError):
                        load_rules(path)
            path.write_text(json.dumps({"rules": [base, dict(base)]}), encoding="utf-8")
            with self.assertRaisesRegex(LeakwrightError, "duplicate rule id"):
                load_rules(path)
            path.write_text('{"no_rules": []}', encoding="utf-8")
            with self.assertRaisesRegex(LeakwrightError, "rules array"):
                load_rules(path)


    def test_regex_and_json_numeric_failures_exit_cleanly(self) -> None:
        base = {"id": "r1", "description": "Test", "regex": "x", "severity": "high"}
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "rules.json"
            payloads = [
                json.dumps({"rules": [dict(base, regex="a{99999999999999999999}")]}),
                json.dumps({"rules": [dict(base, regex="(" * 600 + "a" + ")" * 600)]}),
                '{"rules":[{"id":"r1","description":"Test","regex":"x","entropy":' + "9" * 400 + "}]}",
                '{"rules":[{"id":"r1","description":"Test","regex":"x","entropy":' + "9" * 5000 + "}]}",
                "[" * 3000,
            ]
            for raw in payloads:
                with self.subTest(prefix=raw[:30]):
                    path.write_text(raw, encoding="utf-8")
                    with self.assertRaises(LeakwrightError):
                        load_rules(path)

            bad_rule = dict(base, regex="a{99999999999999999999}")
            path.write_text(json.dumps({"rules": [bad_rule]}), encoding="utf-8")
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = main(["scan", str(root), "--rules", str(path)])
            self.assertEqual(code, 2)
            self.assertEqual(out.getvalue(), "")
            self.assertIn("invalid regex", err.getvalue())
            self.assertNotIn("Traceback", err.getvalue())

    def test_secret_group_range_and_unparticipating_group(self) -> None:
        base = {"id": "r1", "description": "Test", "regex": "token=([A-Za-z]+)", "secret_group": 2}
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "rules.json"
            path.write_text(json.dumps({"rules": [base]}), encoding="utf-8")
            with self.assertRaisesRegex(LeakwrightError, "secret_group"):
                load_rules(path)

            base["regex"] = "x(a)?"
            base["secret_group"] = 1
            path.write_text(json.dumps({"rules": [base]}), encoding="utf-8")
            rules = load_rules(path)
            self.assertEqual(scan_text("x", rules), [])

        value = high_entropy_value()
        found = [
            f
            for f in scan_text(f"password = '{value}'", load_default_rules(), path="a.py")
            if f.rule_id == "generic-high-entropy"
        ]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].secret, value)


if __name__ == "__main__":
    unittest.main()
