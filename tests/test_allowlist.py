import unittest

from leakwright.allowlist import Allowlist, glob_match, parse_allowlist
from leakwright.errors import LeakwrightError


class AllowlistTests(unittest.TestCase):
    def test_globs(self) -> None:
        self.assertTrue(glob_match("keys/a.pem", "*.pem"))
        self.assertTrue(glob_match("a.pem", "*.pem"))
        self.assertTrue(glob_match("vendor/a/b.py", "vendor/**"))
        self.assertTrue(glob_match("src/a.py", "src/*.py"))
        self.assertFalse(glob_match("src/a/b.py", "src/*.py"))
        self.assertTrue(glob_match("nested/secret.txt", "secret.txt"))

    def test_parse_prefixes_and_comments(self) -> None:
        text = "\n".join(
            [
                "# comment",
                "",
                "path:vendor/**",
                "*.min.js",
                "rule:generic-high-entropy",
                "rule:aws-access-key-id path:legacy/**",
                "regex:^PLACEHOLDER",
            ]
        )
        allow = parse_allowlist(text)
        self.assertTrue(allow.ignores_path("vendor/lib/a.py"))
        self.assertTrue(allow.ignores_path("web/app.min.js"))
        self.assertTrue(allow.ignores_rule("generic-high-entropy", "any.py"))
        self.assertTrue(allow.ignores_rule("aws-access-key-id", "legacy/old.py"))
        self.assertFalse(allow.ignores_rule("aws-access-key-id", "src/new.py"))
        self.assertTrue(allow.ignores_secret("PLACEHOLDER-value", ["PLACEHOLDER-value"]))

    def test_inline_allow(self) -> None:
        allow = Allowlist()
        self.assertTrue(allow.inline_allows(["value  # leakwright:allow"], "github-token"))
        self.assertTrue(
            allow.inline_allows(["value  # leakwright:allow github-token, slack-token"], "slack-token")
        )
        self.assertFalse(allow.inline_allows(["value  # leakwright:allow github-token"], "aws-access-key-id"))
        self.assertFalse(allow.inline_allows(["value"], "github-token"))

    def test_invalid_regex_reports_line(self) -> None:
        with self.assertRaises(LeakwrightError) as caught:
            parse_allowlist("regex:(\n")
        self.assertIn("1", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
