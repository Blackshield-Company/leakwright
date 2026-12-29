import math
import random
import unittest

from leakwright.entropy import shannon_entropy
from leakwright.rules import load_default_rules
from leakwright.scanner import scan_text
from leakwright.values import is_mixed, is_placeholder, is_random_enough, is_url_placeholder
from tests.support import high_entropy_value, low_entropy_value


class EntropyTests(unittest.TestCase):
    def test_empty_and_uniform(self) -> None:
        self.assertEqual(shannon_entropy(""), 0.0)
        self.assertEqual(shannon_entropy("a"), 0.0)
        self.assertEqual(shannon_entropy("aaaa"), 0.0)
        self.assertAlmostEqual(shannon_entropy("ab"), 1.0)

    def test_unique_string_is_log2_length(self) -> None:
        value = "abcd"
        self.assertAlmostEqual(shannon_entropy(value), math.log2(len(value)))

    def test_thresholds_separate_placeholders_from_mixed_values(self) -> None:
        self.assertLess(shannon_entropy(low_entropy_value()), 3.5)
        self.assertGreaterEqual(shannon_entropy(high_entropy_value()), 3.5)

    def test_hex_discount_applies_to_mixed_case(self) -> None:
        mixed = "1BedB2Afc15fCA5aA255F7efA5ABf2bA"
        self.assertLess(shannon_entropy(mixed), 3.5)
        self.assertTrue(is_random_enough(mixed, 3.5))
        self.assertFalse(is_random_enough(mixed, 5.0))

    def test_hex_lengths_do_not_collapse_between_20_and_23(self) -> None:
        rng = random.Random(20261228)
        for length in (16, 20, 23, 24):
            values = [
                "".join(rng.choice("0123456789abcdef") for _ in range(length))
                for _ in range(200)
            ]
            passed = sum(is_random_enough(value, 3.5) for value in values)
            self.assertGreaterEqual(passed / len(values), 0.9, msg=str(length))


class ValueClassificationTests(unittest.TestCase):
    def test_placeholder_templates_references_and_word_boundaries(self) -> None:
        for value in (
            "${DB_PASSWORD}",
            "{{ token_value }}",
            "{api_key}",
            "$(TOKEN_VALUE)",
            "%(api_key)s",
            "$API_KEY_VALUE",
            "%API_KEY%",
            "<APIKEYVALUE>",
            "os.environ.get",
            "Settings::ApiKey",
            "config->token",
            "obj.fetch_token()",
            "correct horse battery",
            "the purple monkey dishwasher",
            "foo-bar-baz",
            "https://example.com/callback",
        ):
            with self.subTest(value=value):
                self.assertTrue(is_placeholder(value))

        for value in (
            "correct horse battery staple",
            "xKqT-pLmZ",
            "foo.bar2.baz",
            "A9b7C5d3E1f8G2h4",
        ):
            with self.subTest(value=value):
                self.assertFalse(is_placeholder(value))

    def test_url_password_placeholder_values_via_builtin_rule(self) -> None:
        rules = load_default_rules()
        for password in ("$DB_PASSWORD", "PWD", "UsErNaMe", "token", "pass"):
            with self.subTest(password=password):
                text = "postgres://app:" + password + "@db.example.test/app"
                ids = {f.rule_id for f in scan_text(text, rules)}
                self.assertNotIn("url-password", ids)
                self.assertTrue(is_url_placeholder(password))

        real_password = high_entropy_value()
        text = "postgres://app:" + real_password + "@db.example.test/app"
        found = [f for f in scan_text(text, rules) if f.rule_id == "url-password"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].secret, real_password)
        self.assertEqual(found[0].column, len("postgres://app:") + 1)
        self.assertFalse(is_url_placeholder(real_password))

    def test_is_mixed_and_short_value_entropy_boundary(self) -> None:
        self.assertFalse(is_mixed("abc_def-ghi/jkl:mnop"))
        self.assertFalse(is_mixed("123456"))
        self.assertFalse(is_mixed(""))
        self.assertTrue(is_mixed("abc123"))
        self.assertTrue(is_mixed("abc def"))
        self.assertTrue(is_mixed("caf\u00e92"))

        value = "abcdefgh"
        threshold = 3.0 * math.log2(20) / math.log2(len(value))
        self.assertAlmostEqual(shannon_entropy(value), 3.0)
        self.assertLess(shannon_entropy(value), threshold)
        self.assertTrue(is_random_enough(value, threshold))
        self.assertFalse(is_random_enough(value, threshold * 1.01))


if __name__ == "__main__":
    unittest.main()
