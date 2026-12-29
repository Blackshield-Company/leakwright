import time
import unittest
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory

from leakwright.allowlist import Allowlist, discover_allowlist, glob_match, load_allowlist, parse_allowlist
from leakwright.cli import main
from leakwright.errors import LeakwrightError
from leakwright.rules import load_default_rules
from leakwright.scanner import scan_text
from tests.support import ROOT, aws_access_key_id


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

    def test_dotfile_globs_do_not_cross_match_plain_names(self) -> None:
        self.assertTrue(glob_match(".env", ".env"))
        self.assertTrue(glob_match("sub/.env", ".env"))
        self.assertFalse(glob_match(".env", "env"))
        self.assertFalse(glob_match("env", ".env"))
        self.assertFalse(glob_match("dir/.env", "env"))
        self.assertTrue(glob_match(".github/workflows/ci.yml", ".github/**"))
        self.assertFalse(glob_match(".github/workflows/ci.yml", "github/**"))
        self.assertFalse(glob_match("github/ci.yml", ".github/**"))
        self.assertTrue(glob_match("foo/bar.py", "./foo/*.py"))
        self.assertTrue(glob_match(".env", "./.env"))
        self.assertTrue(glob_match(".env", "/.env"))
        self.assertFalse(glob_match("a.txt", ""))

    def test_load_allowlist_fixture_and_crlf_bom(self) -> None:
        allow = load_allowlist(ROOT / "tests" / "fixtures" / "leakwright.ignore")
        self.assertTrue(allow.ignores_path(".env"))
        self.assertFalse(allow.ignores_path("env"))
        self.assertFalse(allow.ignores_path("nested/env"))
        self.assertTrue(allow.ignores_path("vendor/lib/a.py"))
        self.assertTrue(allow.ignores_path("web/app.generated.json"))
        self.assertTrue(allow.ignores_rule("generic-high-entropy", "src/a.py"))
        self.assertTrue(allow.ignores_rule("aws-access-key-id", "legacy/a.py"))
        self.assertFalse(allow.ignores_rule("aws-access-key-id", "src/a.py"))
        self.assertTrue(allow.ignores_secret("FIXTURE-ALLOWED-9", ["x"]))

        bom_crlf = parse_allowlist(
            "\ufeffrule:aws-access-key-id\r\nrule:github-token\tpath:legacy/**\r\n",
        )
        self.assertTrue(bom_crlf.ignores_rule("aws-access-key-id", "any.py"))
        self.assertTrue(bom_crlf.ignores_rule("github-token", "legacy/a.py"))
        self.assertFalse(bom_crlf.ignores_rule("github-token", "src/a.py"))

    def test_inline_allow_trailing_punctuation_without_ids(self) -> None:
        allow = Allowlist()
        self.assertTrue(allow.inline_allows(["value  # leakwright:allow."], "github-token"))
        self.assertTrue(allow.inline_allows(["value  # leakwright:allow,"], "github-token"))
        self.assertFalse(allow.inline_allows(["value  # leakwright:allowance"], "github-token"))
        self.assertTrue(allow.inline_allows(["value  # leakwright:allow - comment"], "github-token"))

    def test_parse_allowlist_empty_scoped_rule_rejected(self) -> None:
        for bad in ("rule:foo path:\n", "rule: path:bar/**\n", "rule:\n", "path:\n", "regex:\n"):
            with self.subTest(bad=bad), self.assertRaises(LeakwrightError):
                parse_allowlist(bad)

    def test_inline_allow_requires_comment_and_well_formed_ids(self) -> None:
        allow = Allowlist()
        directive = "leakwright:" + "allow"
        embedded_secret = directive + "-Ab9Xy7Zq"
        for line in (
            f'password = "{embedded_secret}"',
            "x = not" + directive,
            'u = "https://example.com/?x=' + directive + '"',
            "x # leakwright:allow ,github-token",
            "x # leakwright:allow @github-token",
            "x # leakwright:allow -github-token",
            "x # leakwright:allow github-token/extra",
        ):
            with self.subTest(line=line):
                self.assertFalse(allow.inline_allows([line], "github-token"))
                self.assertFalse(allow.inline_allows([line], "aws-access-key-id"))

        self.assertTrue(allow.inline_allows(["x // leakwright:allow github-token"], "github-token"))
        self.assertTrue(allow.inline_allows(["x=1;// leakwright:allow"], "github-token"))

        url_and_key = 'u = "https://example.com/?x=' + directive + '" key = "' + aws_access_key_id() + '"'
        ids = {f.rule_id for f in scan_text(url_and_key, load_default_rules())}
        self.assertIn("aws-access-key-id", ids)
        secret_text = "password = " + repr(embedded_secret)
        ids = {f.rule_id for f in scan_text(secret_text, load_default_rules())}
        self.assertIn("generic-high-entropy", ids)

    def test_glob_with_many_double_stars_is_not_exponential(self) -> None:
        path = "/".join(["a"] * 20 + ["b"])
        pattern = "/".join(["**"] * 10 + ["zzz"])
        start = time.monotonic()
        self.assertFalse(glob_match(path, pattern))
        self.assertLess(time.monotonic() - start, 0.2)
        self.assertTrue(glob_match("a/b", "a/**/b"))
        self.assertTrue(glob_match("a/x/y/b", "a/**/b"))
        self.assertTrue(glob_match("a/x/y/c", "a/**/**/c"))

    def test_allowlist_regex_overflow_and_recursion_wrapped(self) -> None:
        for pattern in ("a{99999999999999999999}", "(" * 600 + "a" + ")" * 600):
            with self.subTest(pattern=pattern[:12]), self.assertRaises(LeakwrightError) as caught:
                parse_allowlist("# header\nregex:" + pattern + "\n")
            self.assertIn(":2:", str(caught.exception))

    def test_non_utf8_allowlist_raises_clean_cli_error(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad = root / "bad.ignore"
            bad.write_bytes(b"\xff\xfeinvalid\n")
            with self.assertRaisesRegex(LeakwrightError, "cannot read allowlist"):
                load_allowlist(bad)
            (root / "clean.txt").write_text("nothing here\n", encoding="utf-8")
            err = StringIO()
            with redirect_stderr(err):
                self.assertEqual(main(["scan", str(root), "--allowlist", str(bad), "--quiet"]), 2)
                (root / ".leakwrightignore").write_bytes(b"\xff\xfe")
                self.assertEqual(main(["scan", str(root), "--quiet"]), 2)
            self.assertIn("cannot read allowlist", err.getvalue())
            self.assertNotIn("Traceback", err.getvalue())


    def test_question_mark_glob_and_trailing_slash(self) -> None:
        self.assertTrue(glob_match("src/a.py", "src/?.py"))
        self.assertFalse(glob_match("src/ab.py", "src/?.py"))
        self.assertFalse(glob_match("src/.py", "src/?.py"))
        self.assertTrue(glob_match("src/x/b.py", "src/?/b.py"))
        self.assertFalse(glob_match("src/x/y/b.py", "src/?/b.py"))
        self.assertFalse(glob_match("src/ab/b.py", "src/?/b.py"))

        self.assertTrue(glob_match("vendor/a/b.py", "vendor/"))
        self.assertFalse(glob_match("vendor", "vendor/"))
        self.assertFalse(glob_match("other/a.py", "vendor/"))
        self.assertTrue(glob_match(".\\vendor\\a.py", "./vendor/"))
        self.assertTrue(glob_match("././src/app.py", "//src/*.py"))

    def test_regex_allowlist_matches_line_text_around_secret(self) -> None:
        secret = aws_access_key_id()
        allow = parse_allowlist("regex:approved-by-sec-team\n")
        self.assertFalse(allow.ignores_secret(secret, ["unrelated context"]))
        self.assertTrue(allow.ignores_secret(secret, ["prefix approved-by-sec-team suffix"]))
        self.assertTrue(allow.ignores_secret("approved-by-sec-team-token", ["x"]))

        rules = load_default_rules()
        marked = secret + "  approved-by-sec-team\n"
        self.assertEqual(scan_text(marked, rules, allow=allow), [])
        nearby = secret + "\nunrelated approved-by-sec-team\n"
        found = scan_text(nearby, rules, allow=allow)
        self.assertEqual(len(found), 1)
        self.assertEqual((found[0].line, found[0].rule_id), (1, "aws-access-key-id"))

    def test_allowlist_error_origin_missing_file_and_directory_candidate(self) -> None:
        with self.assertRaises(LeakwrightError) as caught:
            parse_allowlist("# ok\npath:ok\n\nregex:[\n", origin="project.ignore")
        self.assertIn("project.ignore:4: invalid regex", str(caught.exception))

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaisesRegex(LeakwrightError, "cannot read allowlist"):
                load_allowlist(root / "missing.ignore")

            candidate = root / ".leakwrightignore"
            candidate.mkdir()
            empty = discover_allowlist(root)
            self.assertEqual(empty, Allowlist())

            candidate.rmdir()
            candidate.write_text("path:generated/**\n", encoding="utf-8")
            discovered = discover_allowlist(root)
            self.assertTrue(discovered.ignores_path("generated/out.txt"))
            self.assertFalse(discovered.ignores_path("src/out.txt"))


if __name__ == "__main__":
    unittest.main()
