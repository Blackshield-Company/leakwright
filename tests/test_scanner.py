import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory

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
