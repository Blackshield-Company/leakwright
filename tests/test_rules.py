import unittest

from leakwright.allowlist import Allowlist
from leakwright.rules import load_default_rules
from leakwright.scanner import scan_text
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


if __name__ == "__main__":
    unittest.main()
