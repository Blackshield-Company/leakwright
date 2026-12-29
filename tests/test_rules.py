import json
import re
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


class RuleValidationEdgeTests(unittest.TestCase):
    def test_bare_list_rules_defaults_normalization_and_multiline(self) -> None:
        payload = [
            {"id": "  first-rule  ", "description": "  First rule  ", "regex": "ALPHA", "severity": " HIGH "},
            {"id": "second-rule", "description": "Second rule", "regex": "^beta$"},
        ]
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "rules.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            rules = load_rules(path)

            with self.assertRaisesRegex(LeakwrightError, "cannot read rules file"):
                load_rules(Path(tmp) / "absent.json")

        self.assertEqual([r.id for r in rules], ["first-rule", "second-rule"])
        self.assertEqual(rules[0].description, "First rule")
        self.assertEqual(rules[0].severity, "high")
        self.assertEqual(rules[1].severity, "medium")
        self.assertIsNone(rules[1].entropy)
        self.assertEqual(rules[1].secret_group, 0)
        self.assertEqual(rules[1].keywords, ())
        self.assertEqual(rules[1].exclude_paths, ())
        self.assertFalse(rules[1].mixed)
        self.assertFalse(rules[1].skip_placeholders)
        for rule in rules:
            self.assertTrue(rule.regex.flags & re.MULTILINE)

        found = scan_text("ALPHA\nbeta", rules)
        self.assertEqual([(f.rule_id, f.line) for f in found], [("first-rule", 1), ("second-rule", 2)])

    def test_rule_validation_error_messages_cover_fields(self) -> None:
        base = {"id": "r1", "description": "Test rule", "regex": "x{10}"}
        cases: list[tuple[dict, str]] = [
            ({"id": None}, "missing id"),
            ({"id": "   "}, "missing id"),
            ({"description": 7}, "missing description"),
            ({"description": " "}, "missing description"),
            ({"regex": ""}, "missing regex"),
            ({"regex": 99}, "missing regex"),
            ({"severity": "  "}, "invalid severity"),
            ({"severity": 3}, "invalid severity"),
            ({"entropy": "high"}, "entropy must be a number"),
            ({"entropy": True}, "entropy must be a number"),
            ({"entropy": -0.01}, "entropy must be a finite non-negative number"),
            ({"secret_group": "0"}, "secret_group must be a non-negative integer"),
            ({"secret_group": 0.5}, "secret_group must be a non-negative integer"),
            ({"secret_group": -1}, "secret_group must be a non-negative integer"),
            ({"keywords": "abc"}, "keywords must be a list of strings"),
            ({"keywords": ["ok", 1]}, "keywords must be a list of strings"),
            ({"exclude_paths": "*.py"}, "exclude_paths must be a list of strings"),
            ({"exclude_paths": ["*.py", 3]}, "exclude_paths must be a list of strings"),
            ({"skip_placeholders": "true"}, "skip_placeholders must be true or false"),
            ({"skip_placeholders": 1}, "skip_placeholders must be true or false"),
        ]
        missing_field = [
            ({k: v for k, v in base.items() if k != "id"}, "missing id"),
            ({k: v for k, v in base.items() if k != "description"}, "missing description"),
            ({k: v for k, v in base.items() if k != "regex"}, "missing regex"),
        ]
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "rules.json"
            for overrides, fragment in cases:
                item = dict(base, **overrides)
                with self.subTest(overrides=overrides):
                    path.write_text(json.dumps({"rules": [base, item]}), encoding="utf-8")
                    with self.assertRaises(LeakwrightError) as caught:
                        load_rules(path)
                    message = str(caught.exception)
                    prefix = f"{path} rule 2: " if fragment.startswith("missing ") else "r1: "
                    self.assertEqual(message, f"{prefix}{fragment}")

            for item, fragment in [*missing_field, ("not-a-dict", "expected an object")]:
                with self.subTest(fragment=fragment):
                    path.write_text(json.dumps({"rules": [base, item]}), encoding="utf-8")
                    with self.assertRaises(LeakwrightError) as caught:
                        load_rules(path)
                    self.assertEqual(str(caught.exception), f"{path} rule 2: {fragment}")

            inf_payload = '{"rules":[{"id":"r1","description":"T","regex":"x","entropy":1e400}]}'
            path.write_text(inf_payload, encoding="utf-8")
            with self.assertRaisesRegex(LeakwrightError, "entropy must be a finite non-negative number"):
                load_rules(path)

    def test_configure_rules_disable_and_threshold_interaction(self) -> None:
        rules = load_default_rules()
        original_entropies = [r.entropy for r in rules]

        scaled = configure_rules(rules, entropy_threshold="4.25")
        self.assertEqual(len(scaled), len(rules))
        for original, configured in zip(rules, scaled):
            if original.entropy is None:
                self.assertIs(configured, original)
            else:
                self.assertEqual(configured.entropy, 4.25)
        self.assertEqual([r.entropy for r in rules], original_entropies)

        disabled = configure_rules(rules, entropy_threshold=4.25, disable_entropy=True)
        expected_specific = [r for r in rules if r.entropy is None]
        self.assertEqual(disabled, expected_specific)

        zero = configure_rules(rules, entropy_threshold=0)
        self.assertEqual([r.entropy for r in zero if r.entropy is not None], [0.0, 0.0, 0.0, 0.0])

        for bad in ("not-a-number", "nan", object()):
            with self.subTest(bad=bad), self.assertRaisesRegex(LeakwrightError, "non-negative number"):
                configure_rules(rules, entropy_threshold=bad)


if __name__ == "__main__":
    unittest.main()
