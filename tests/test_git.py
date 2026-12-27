import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from leakwright.allowlist import Allowlist
from leakwright.gitutil import added_chunks
from leakwright.rules import load_default_rules
from leakwright.scanner import scan_directory, scan_history, scan_staged, scan_text
from tests.support import aws_access_key_id, git


class GitTests(unittest.TestCase):
    def test_added_chunk_parser(self) -> None:
        secret = aws_access_key_id()
        diff = "\n".join(
            [
                "diff --git a/app.py b/app.py",
                "--- a/app.py",
                "+++ b/app.py",
                "@@ -0,0 +4,2 @@",
                "+ok",
                "+" + secret,
                "diff --git a/gone.py b/gone.py",
                "--- a/gone.py",
                "+++ /dev/null",
                "@@ -1 +0,0 @@",
                "-old",
            ]
        )
        chunks = added_chunks(diff, commit="abc123")
        self.assertEqual(len(chunks), 1)
        self.assertEqual(chunks[0].path, "app.py")
        self.assertEqual(chunks[0].start_line, 4)
        self.assertEqual(chunks[0].commit, "abc123")
        findings = scan_text(
            chunks[0].text,
            load_default_rules(),
            path=chunks[0].path,
            commit=chunks[0].commit,
            line_offset=chunks[0].start_line - 1,
        )
        self.assertEqual(findings[0].line, 5)
        self.assertEqual(findings[0].commit, "abc123")

    def test_added_line_that_looks_like_a_header(self) -> None:
        diff = "\n".join(
            [
                "diff --git a/f b/f",
                "--- a/f",
                "+++ b/f",
                "@@ -0,0 +1 @@",
                "+++ keep me",
            ]
        )
        chunks = added_chunks(diff)
        self.assertEqual(chunks[0].text, "++ keep me")

    def test_staged_scan_uses_index_not_worktree(self) -> None:
        secret = aws_access_key_id()
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-b", "main")
            app = repo / "app.txt"
            app.write_text("clean\n", encoding="utf-8")
            git(repo, "add", "app.txt")
            git(repo, "commit", "-m", "init")
            app.write_text("clean\n" + secret + "\n", encoding="utf-8")
            git(repo, "add", "app.txt")
            app.write_text("clean\n", encoding="utf-8")
            staged = scan_staged(repo, load_default_rules(), Allowlist())
            tree = scan_directory(repo, load_default_rules(), Allowlist())
        self.assertTrue(any(item.rule_id == "aws-access-key-id" for item in staged.findings))
        self.assertEqual(tree.findings, [])

    def test_history_scan_reports_introducing_commit(self) -> None:
        secret = aws_access_key_id()
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-b", "main")
            app = repo / "app.txt"
            app.write_text(secret + "\n", encoding="utf-8")
            git(repo, "add", "app.txt")
            git(repo, "commit", "-m", "add secret")
            first = git(repo, "rev-parse", "HEAD").stdout.strip()
            app.write_text("clean\n", encoding="utf-8")
            git(repo, "add", "app.txt")
            git(repo, "commit", "-m", "remove secret")
            history = scan_history(repo, load_default_rules(), Allowlist())
            tree = scan_directory(repo, load_default_rules(), Allowlist())
        self.assertTrue(any(item.commit == first and item.rule_id == "aws-access-key-id" for item in history.findings))
        self.assertEqual(tree.findings, [])
        self.assertNotIn(secret, "".join(item.path for item in history.findings))

    def test_empty_repository_staged_scan(self) -> None:
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-b", "main")
            result = scan_staged(repo, load_default_rules(), Allowlist())
        self.assertEqual(result.findings, [])


if __name__ == "__main__":
    unittest.main()
