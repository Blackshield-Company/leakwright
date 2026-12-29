import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import mock

from leakwright.allowlist import Allowlist, parse_allowlist
from leakwright.cli import main
from leakwright.rules import configure_rules, load_default_rules
from leakwright.scanner import scan_directory, scan_target, scan_text
from tests.support import (
    ROOT,
    all_secrets,
    aws_access_key_id,
    github_token,
    high_entropy_value,
    low_entropy_value,
)


class ScannerTests(unittest.TestCase):
    def test_directory_scan_reports_relative_path(self) -> None:
        secret = aws_access_key_id()
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "nested" / "app.txt"
            target.parent.mkdir()
            target.write_text("prefix " + secret + "\n", encoding="utf-8")
            result = scan_directory(root, load_default_rules(), Allowlist())
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].path, "nested/app.txt")
        self.assertEqual(result.findings[0].line, 1)
        self.assertGreater(result.findings[0].column, 1)
        self.assertNotIn(secret, repr(result.findings[0]))

    def test_crlf_line_numbers(self) -> None:
        secret = github_token()
        text = "clean\r\n" + secret + "\r\n"
        findings = scan_text(text, load_default_rules(), path="a.txt")
        self.assertEqual(findings[0].line, 2)

    def test_inline_and_file_allowlist(self) -> None:
        secret = aws_access_key_id()
        allowed = secret + "  # leakwright:allow\n"
        self.assertEqual(scan_text(allowed, load_default_rules(), path="a.txt"), [])
        specific = secret + "  # leakwright:allow aws-access-key-id\n" + github_token() + "\n"
        ids = {item.rule_id for item in scan_text(specific, load_default_rules(), path="a.txt")}
        self.assertEqual(ids, {"github-token"})
        allow = parse_allowlist("path:skip/**\nrule:aws-access-key-id\n")
        self.assertEqual(scan_text(secret, load_default_rules(), path="skip/a.txt", allow=allow), [])
        self.assertEqual(scan_text(secret, load_default_rules(), path="keep/a.txt", allow=allow), [])

    def test_regex_allowlist(self) -> None:
        secret = aws_access_key_id()
        allow = parse_allowlist("regex:" + "AK" + "IAFAKE")
        self.assertEqual(scan_text(secret, load_default_rules(), path="a.txt", allow=allow), [])

    def test_multiline_match_not_suppressed_by_following_line(self) -> None:
        import re

        from leakwright.models import Rule

        rule = Rule(
            id="multiline-marker",
            description="test multiline",
            pattern=r"token=[^\n]+\n",
            regex=re.compile(r"token=[^\n]+\n"),
        )
        text = "token=secretvalue\n# leakwright:allow\n"
        found = scan_text(text, [rule], allow=Allowlist())
        self.assertEqual(len(found), 1)
        self.assertEqual((found[0].line, found[0].end_line), (1, 2))

        allow = parse_allowlist("regex:ALLOWED_LINE\n")
        self.assertEqual(scan_text("token=ALLOWED_LINE\n", [rule], allow=allow), [])
        for following in ("ALLOWED_LINE\n", "leakwright:allow\n"):
            text = "token=secretvalue\n" + following
            self.assertEqual(len(scan_text(text, [rule], allow=allow)), 1)

    def test_entropy_override_and_disable(self) -> None:
        high = "api_key" + " = \"" + high_entropy_value() + "\"\n"
        low = "api_key" + " = \"" + low_entropy_value() + "\"\n"
        strict = configure_rules(load_default_rules(), entropy_threshold=10.0)
        loose = configure_rules(load_default_rules(), entropy_threshold=1.0)
        disabled = configure_rules(load_default_rules(), disable_entropy=True)
        self.assertFalse(any(item.rule_id == "generic-high-entropy" for item in scan_text(high, strict)))
        self.assertTrue(any(item.rule_id == "generic-high-entropy" for item in scan_text(low, loose)))
        self.assertFalse(any(item.rule_id == "generic-high-entropy" for item in scan_text(high, disabled)))

    def test_skips_binary_and_large_files(self) -> None:
        secret = aws_access_key_id()
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            binary = root / "blob.txt"
            binary.write_bytes(b"\x00" + secret.encode("ascii"))
            large = root / "big.txt"
            large.write_text(secret + ("x" * 50), encoding="utf-8")
            result = scan_directory(root, load_default_rules(), Allowlist(), max_bytes=16)
        self.assertEqual(result.findings, [])

    def test_repository_source_has_no_constructed_secrets(self) -> None:
        secrets = all_secrets()
        skip = {".git", "__pycache__", "dist", ".venv", "venv", "build"}
        for path in ROOT.rglob("*"):
            if not path.is_file() or any(part in skip for part in path.parts):
                continue
            if path.suffix.lower() not in {".py", ".md", ".json", ".yml", ".toml", ".txt", ".in"}:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            for secret in secrets:
                self.assertNotIn(secret, text, msg=str(path.relative_to(ROOT)))

    def test_repository_tree_is_clean(self) -> None:
        result = scan_directory(ROOT, load_default_rules(), Allowlist())
        self.assertEqual(result.findings, [], msg=repr(result.findings))
        self.assertEqual(result.errors, [])

    @unittest.skipIf(os.name == "nt", "POSIX symlink semantics")
    def test_explicit_symlink_scanned_while_directory_walk_skips_links(self) -> None:
        secret = aws_access_key_id()
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            outside = base / "outside"
            outside.mkdir()
            real = outside / "real.txt"
            real.write_text(secret + "\n", encoding="utf-8")
            scan_root = base / "scan"
            scan_root.mkdir()
            link = scan_root / "link.txt"
            link.symlink_to(real)
            broken = scan_root / "broken.txt"
            broken.symlink_to(outside / "missing.txt")

            walked = scan_directory(scan_root, load_default_rules(), Allowlist())
            self.assertEqual(walked.findings, [])
            self.assertEqual(walked.errors, [])
            self.assertEqual(walked.files_scanned, 0)

            explicit = scan_target(link, load_default_rules(), Allowlist())
            self.assertEqual(explicit.files_scanned, 1)
            self.assertEqual([f.path for f in explicit.findings], ["link.txt"])
            self.assertEqual(explicit.findings[0].rule_id, "aws-access-key-id")

            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = main(["scan", str(link), "-f", "json"])
            self.assertEqual(code, 1, err.getvalue())
            self.assertNotIn(secret, out.getvalue())

    def test_large_max_bytes_reads_files_without_allocation_overflow(self) -> None:
        secret = aws_access_key_id()
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "small.txt").write_text(secret + "\n", encoding="utf-8")
            rules = load_default_rules()
            for max_bytes in (10**12, 10**30, (1 << 63) - 1):
                with self.subTest(max_bytes=max_bytes):
                    result = scan_directory(root, rules, Allowlist(), max_bytes=max_bytes)
                    self.assertEqual(result.errors, [])
                    self.assertEqual(result.warnings, [])
                    self.assertEqual(result.files_scanned, 1)
                    self.assertEqual([f.rule_id for f in result.findings], ["aws-access-key-id"])

            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = main(["scan", str(root), "--max-bytes", str(10**30), "--quiet"])
            self.assertEqual(code, 1)
            self.assertEqual(out.getvalue(), "")
            self.assertNotIn("Traceback", err.getvalue())

    @unittest.skipIf(os.name == "nt", "POSIX symlink semantics")
    def test_explicit_file_through_symlinked_parent_uses_relative_name(self) -> None:
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            real = base / "real"
            real.mkdir()
            secret_file = real / "secret.txt"
            secret_file.write_text(aws_access_key_id() + "\n", encoding="utf-8")
            link_dir = base / "link_dir"
            link_dir.symlink_to(real, target_is_directory=True)

            result = scan_target(link_dir / "secret.txt", load_default_rules(), Allowlist())
            self.assertEqual(result.errors, [])
            self.assertEqual(result.files_scanned, 1)
            self.assertEqual([f.path for f in result.findings], ["secret.txt"])

            link_file = real / "alias.txt"
            link_file.symlink_to(secret_file)
            linked = scan_target(link_dir / "alias.txt", load_default_rules(), Allowlist())
            self.assertEqual([f.path for f in linked.findings], ["alias.txt"])

    @unittest.skipIf(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0), "needs POSIX permissions")
    def test_unreadable_subdirectories_and_root_record_errors(self) -> None:
        secret = aws_access_key_id()
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            locked = root / "locked_sub"
            locked.mkdir()
            (locked / "secret.txt").write_text(secret + "\n", encoding="utf-8")
            locked.chmod(0o000)
            try:
                result = scan_directory(root, load_default_rules(), Allowlist())
                self.assertTrue(any("locked_sub" in e for e in result.errors), result.errors)
                self.assertEqual(result.findings, [])
                out, err = StringIO(), StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    code = main(["scan", str(root), "--quiet"])
                self.assertEqual(code, 2)
                self.assertIn("unreadable", err.getvalue())
            finally:
                locked.chmod(0o755)

            locked_root = root / "locked_root"
            locked_root.mkdir()
            locked_root.chmod(0o000)
            try:
                result = scan_directory(locked_root, load_default_rules(), Allowlist())
                self.assertTrue(result.errors)
            finally:
                locked_root.chmod(0o755)

    def test_size_limit_applies_to_bytes_read(self) -> None:
        secret = aws_access_key_id()
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "growing.txt"
            target.write_text(secret + "\n", encoding="utf-8")
            real_stat = Path.stat

            def fake_stat(self, *args, **kwargs):
                info = real_stat(self, *args, **kwargs)
                if self == target:
                    return SimpleNamespace(st_mode=info.st_mode, st_size=0)
                return info

            with mock.patch.object(Path, "stat", fake_stat):
                result = scan_directory(root, load_default_rules(), Allowlist(), max_bytes=10)
        self.assertEqual(result.findings, [])
        self.assertEqual(result.files_scanned, 0)
        self.assertEqual(len(result.warnings), 1)
        self.assertIn("growing.txt", result.warnings[0])

    @unittest.skipIf(os.name == "nt" or not hasattr(os, "O_NOFOLLOW"), "requires O_NOFOLLOW")
    def test_symlink_swap_after_walk_not_followed(self) -> None:
        secret = aws_access_key_id()
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "scan"
            outside = base / "outside"
            root.mkdir()
            outside.mkdir()
            victim = root / "victim.txt"
            victim.write_text("clean\n", encoding="utf-8")
            target = outside / "secret.txt"
            target.write_text(secret + "\n", encoding="utf-8")

            original = Path.is_symlink
            state = {"done": False}

            def swap(self):
                result = original(self)
                if self == victim and not state["done"]:
                    state["done"] = True
                    victim.unlink()
                    victim.symlink_to(target)
                return result

            with mock.patch.object(Path, "is_symlink", swap):
                result = scan_directory(root, load_default_rules(), Allowlist())
        self.assertEqual(result.findings, [])
        self.assertEqual(result.files_scanned, 0)

    def test_per_file_finding_limit_reports_truncation(self) -> None:
        secret = aws_access_key_id()
        rules = load_default_rules()
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text((secret + "\n") * 8, encoding="utf-8")
            (root / "b.txt").write_text((secret + "\n") * 8, encoding="utf-8")
            with mock.patch("leakwright.scanner.MAX_FINDINGS_PER_FILE", 5):
                result = scan_directory(root, rules, Allowlist())

            (root / "a.txt").write_text((secret + "\n") * 5, encoding="utf-8")
            (root / "b.txt").unlink()
            with mock.patch("leakwright.scanner.MAX_FINDINGS_PER_FILE", 5):
                exact = scan_directory(root, rules, Allowlist())

        self.assertEqual(len(result.findings), 10)
        self.assertEqual(len(result.errors), 2)
        self.assertTrue(any("a.txt" in e for e in result.errors))
        self.assertTrue(any("b.txt" in e for e in result.errors))
        self.assertEqual(len(exact.findings), 5)
        self.assertEqual(exact.errors, [])

    def test_utf32_files_with_bom_scanned(self) -> None:
        token = github_token()
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "le.txt").write_bytes(b"\xff\xfe\x00\x00" + token.encode("utf-32-le"))
            (root / "be.txt").write_bytes(b"\x00\x00\xfe\xff" + token.encode("utf-32-be"))
            result = scan_directory(root, load_default_rules(), Allowlist())
        self.assertEqual({f.path for f in result.findings}, {"le.txt", "be.txt"})


if __name__ == "__main__":
    unittest.main()
