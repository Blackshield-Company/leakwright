import errno
import io
import json
import os
import subprocess
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

from leakwright.allowlist import Allowlist
from leakwright.cli import main
from leakwright.errors import LeakwrightError
from leakwright.gitutil import (
    _git_env,
    _git_unquote,
    _history_lines,
    added_chunks,
    git_root,
    hooks_directory,
    iter_commit_messages,
    iter_history_diffs,
    staged_diff,
)
from leakwright.rules import load_default_rules
from leakwright.scanner import scan_directory, scan_history, scan_staged, scan_text
from tests.support import ROOT, aws_access_key_id, github_token, git


def _run_main(argv: list[str]) -> tuple[int, str, str]:
    out, err = StringIO(), StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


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

    def test_c_quoted_diff_paths_with_space_and_trailing_tab(self) -> None:
        diff = "\n".join(
            [
                'diff --git "a/has\\"quote and space.txt" "b/has\\"quote and space.txt"',
                "--- /dev/null",
                '+++ "b/has\\"quote and space.txt"\t',
                "@@ -0,0 +1 @@",
                "+first",
                'diff --git "a/both\\\\and space.txt" "b/both\\\\and space.txt"',
                "--- /dev/null",
                '+++ "b/both\\\\and space.txt"\t',
                "@@ -0,0 +2,2 @@",
                "+alpha",
                "+beta",
                'diff --git "a/tab and \\"quote\\t.txt" "b/tab and \\"quote\\t.txt"',
                "--- /dev/null",
                '+++ "b/tab and \\"quote\\t.txt"\t',
                "@@ -0,0 +1 @@",
                "+tab",
                "diff --git a/plain space.txt b/plain space.txt",
                "--- /dev/null",
                "+++ b/plain space.txt\t",
                "@@ -0,0 +3 @@",
                "+plain",
            ]
        )
        chunks = added_chunks(diff)
        self.assertEqual(
            [(c.path, c.start_line, c.text) for c in chunks],
            [
                ('has"quote and space.txt', 1, "first"),
                ("both\\and space.txt", 2, "alpha\nbeta"),
                ('tab and "quote\t.txt', 1, "tab"),
                ("plain space.txt", 3, "plain"),
            ],
        )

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

    def test_added_chunks_fixture_special_paths_and_binary(self) -> None:
        template = (ROOT / "tests" / "fixtures" / "edge.patch").read_text(encoding="utf-8")
        diff = template.replace("__SECRET__", aws_access_key_id())
        chunks = added_chunks(diff, commit="abc1234")
        self.assertEqual([c.path for c in chunks], [
            "endspace.txt ",
            "bell\afile.txt",
            "back/slash.txt" if os.name == "nt" else "back\\slash.txt",
        ])
        self.assertEqual(chunks[0].start_line, 1)
        self.assertEqual(chunks[0].text.splitlines(), ["line one", aws_access_key_id()])
        rules = load_default_rules()
        found = [
            f
            for chunk in chunks
            for f in scan_text(
                chunk.text,
                rules,
                path=chunk.path,
                commit=chunk.commit,
                line_offset=chunk.start_line - 1,
            )
        ]
        self.assertEqual(
            {(f.path, f.line) for f in found},
            {
                ("endspace.txt ", 2),
                ("bell\afile.txt", 1),
                ("back/slash.txt" if os.name == "nt" else "back\\slash.txt", 1),
            },
        )

    def test_git_unquote_control_escapes_and_octal_bounds(self) -> None:
        self.assertEqual(
            _git_unquote('"a\\ab\\bc\\fd\\re\\vf"'),
            "a" + "\a" + "b" + "\b" + "c" + "\f" + "d" + "\r" + "e" + "\v" + "f",
        )
        self.assertEqual(_git_unquote('"\\777\\377"'), "\ufffd\ufffd")
        self.assertEqual(_git_unquote('"\\101\\102"'), "AB")
        diff = "\n".join([
            "diff --git a/x b/x",
            "--- /dev/null",
            "+++ b/trail .txt\t",
            "@@ -0,0 +3 @@",
            "+hello",
        ])
        self.assertEqual(added_chunks(diff)[0].path, "trail .txt")
        self.assertEqual(added_chunks(diff)[0].start_line, 3)

    def test_empty_repo_staged_secret_and_empty_history(self) -> None:
        secret = aws_access_key_id()
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-b", "main")
            (repo / "first.txt").write_text(secret + "\n", encoding="utf-8")
            git(repo, "add", "first.txt")
            rules = load_default_rules()
            staged = scan_staged(repo, rules, Allowlist())
            self.assertTrue(any(f.rule_id == "aws-access-key-id" for f in staged.findings))
            self.assertEqual(scan_history(repo, rules, Allowlist()).findings, [])
            code, out, err = _run_main(["scan", "--history", "-f", "json", str(repo)])
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["count"], 0)
            self.assertNotIn(secret, out)

    def test_history_includes_detached_head_only_commits_and_shallow_tip(self) -> None:
        secret = github_token()
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "src"
            repo.mkdir()
            git(repo, "init", "-b", "main")
            (repo / "a.txt").write_text("clean\n", encoding="utf-8")
            git(repo, "add", "a.txt")
            git(repo, "commit", "-m", "base")
            git(repo, "checkout", "--detach", "-q")
            (repo / "only_head.txt").write_text(secret + "\n", encoding="utf-8")
            git(repo, "add", "only_head.txt")
            git(repo, "commit", "-m", "detached commit")
            detached_sha = git(repo, "rev-parse", "HEAD").stdout.strip()
            git(repo, "branch", "-D", "main")

            history = scan_history(repo, load_default_rules(), Allowlist())
            self.assertTrue(
                any(f.path == "only_head.txt" and f.commit == detached_sha for f in history.findings)
            )

            shallow = base / "shallow"
            git(base, "clone", "--depth", "1", "file://" + str(repo), str(shallow))
            shallow_history = scan_history(shallow, load_default_rules(), Allowlist())
            self.assertTrue(any(f.path == "only_head.txt" and f.commit == detached_sha for f in shallow_history.findings))

    def test_staged_symlink_target_scanned_and_binary_blob_skipped(self) -> None:
        github = github_token()
        url_pw = "aB3x" + "Y9qR" + "7mN2" + "kL8p" + "Q4wZ"
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-b", "main")
            if os.name != "nt":
                os.symlink("postgres://" + "user:" + url_pw + "@db.example.com/app", repo / "db.url")
            (repo / "blob.bin").write_bytes(b"\x00\x01\x02" + github.encode("ascii") + b"\x00\xff\n")
            git(repo, "add", ".")
            found = scan_staged(repo, load_default_rules(), Allowlist()).findings
        ids = {(f.path, f.rule_id) for f in found}
        self.assertNotIn(("blob.bin", "github-token"), ids)
        if os.name != "nt":
            self.assertIn(("db.url", "url-password"), ids)

    def test_staged_positions_keep_git_lines_with_bare_cr_and_bom(self) -> None:
        aws = aws_access_key_id()
        gh = github_token()
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-b", "main")
            cr_path = repo / "cr.txt"
            prefix = b"one\n\x0ctwo\r"
            cr_path.write_bytes(prefix + aws.encode("ascii") + b"\n")
            git(repo, "add", "cr.txt")

            cr_findings = [
                f for f in scan_staged(repo, load_default_rules(), Allowlist()).findings
                if f.path == "cr.txt"
            ]
            self.assertEqual(len(cr_findings), 1)
            self.assertEqual(cr_findings[0].line, 2)
            self.assertEqual(cr_findings[0].end_line, 2)
            self.assertEqual(cr_findings[0].column, len(prefix.split(b"\n")[-1].decode("ascii")) + 1)

            bom_path = repo / "bom.txt"
            bom_path.write_text("\n" * 5, encoding="utf-8")
            git(repo, "add", "bom.txt")
            git(repo, "commit", "-m", "base")
            with bom_path.open("a", encoding="utf-8") as handle:
                handle.write("\ufeff" + gh + "\n")
            git(repo, "add", "bom.txt")
            bom_findings = [
                f for f in scan_staged(repo, load_default_rules(), Allowlist()).findings
                if f.path == "bom.txt" and f.rule_id == "github-token"
            ]
            self.assertEqual(len(bom_findings), 1)
            self.assertEqual(bom_findings[0].line, 6)
            self.assertEqual(bom_findings[0].column, 2)

    def test_staged_and_history_per_file_truncation_reported(self) -> None:
        secret = aws_access_key_id()
        rules = load_default_rules()
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-b", "main")
            staged_file = repo / "staged.txt"
            staged_file.write_text("".join(f"line {i}\n" for i in range(12)), encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "base")

            lines = [secret if i % 2 == 0 else f"line {i}" for i in range(12)]
            staged_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
            git(repo, "add", "staged.txt")
            with mock.patch("leakwright.scanner.MAX_FINDINGS_PER_FILE", 5):
                staged = scan_staged(repo, rules, Allowlist())
            self.assertEqual(len(staged.findings), 5)
            self.assertTrue(
                any("truncated findings while scanning staged.txt" in e for e in staged.errors),
                staged.errors,
            )

            history_file = repo / "history.txt"
            history_file.write_text((secret + "\n") * 8, encoding="utf-8")
            git(repo, "add", "history.txt")
            git(repo, "commit", "-m", "add history secret")
            with mock.patch("leakwright.scanner.MAX_FINDINGS_PER_FILE", 5):
                history = scan_history(repo, rules, Allowlist())
            history_findings = [f for f in history.findings if f.path == "history.txt"]
            self.assertEqual(len(history_findings), 5)
            self.assertTrue(
                any("truncated findings while scanning history.txt" in e for e in history.errors),
                history.errors,
            )

    def test_malformed_ref_history_fails_cleanly(self) -> None:
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-b", "main")
            (repo / "a.txt").write_text("clean\n", encoding="utf-8")
            git(repo, "add", "a.txt")
            git(repo, "commit", "-m", "init")
            broken = repo / ".git" / "refs" / "heads" / "broken"
            broken.write_text("not-a-valid-object-id\n", encoding="utf-8")
            with self.assertRaises(LeakwrightError):
                scan_history(repo, load_default_rules(), Allowlist())
            code, out, err = _run_main(["scan", "--history", str(repo)])
            self.assertEqual(code, 2)
            self.assertEqual(out, "")
            self.assertIn("leakwright:", err)
            self.assertNotIn("Traceback", err)

    def test_missing_git_binary_raises_leakwright_error(self) -> None:
        with TemporaryDirectory() as tmp:
            empty_bin = Path(tmp) / "bin"
            empty_bin.mkdir()
            repo = Path(tmp) / "repo"
            repo.mkdir()
            with mock.patch.dict(os.environ, {"PATH": str(empty_bin)}):
                with self.assertRaisesRegex(LeakwrightError, "git is not installed"):
                    scan_staged(repo, load_default_rules(), Allowlist())

    def test_inherited_git_dir_does_not_redirect_staged_scan(self) -> None:
        secret = aws_access_key_id()
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            outer = base / "outer"
            inner = base / "inner"
            for repo, body in ((outer, "outer.txt"), (inner, "inner.txt")):
                repo.mkdir()
                git(repo, "init", "-b", "main")
                (repo / body).write_text("clean\n", encoding="utf-8")
                git(repo, "add", ".")
                git(repo, "commit", "-m", "base")
            (inner / "inner.txt").write_text(secret + "\n", encoding="utf-8")
            git(inner, "add", "inner.txt")

            for extra in (
                {"GIT_DIR": str(outer / ".git")},
                {"GIT_DIR": str(outer / ".git"), "GIT_WORK_TREE": str(outer)},
            ):
                with self.subTest(extra=extra), mock.patch.dict(os.environ, extra):
                    result = scan_staged(inner, load_default_rules(), Allowlist())
                    self.assertEqual([f.path for f in result.findings], ["inner.txt"])
                    self.assertEqual(git_root(inner), inner.resolve())

    def test_custom_git_index_file_still_used_for_staged_scan(self) -> None:
        secret = github_token()
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-b", "main")
            (repo / "tracked.txt").write_text("clean\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "base")
            alt_index = repo / ".git" / "alt-index"
            env = {**os.environ, "GIT_INDEX_FILE": str(alt_index)}
            subprocess.run(["git", "read-tree", "HEAD"], cwd=repo, env=env, check=True, capture_output=True)
            (repo / "extra.txt").write_text(secret + "\n", encoding="utf-8")
            subprocess.run(["git", "add", "extra.txt"], cwd=repo, env=env, check=True, capture_output=True)
            with mock.patch.dict(os.environ, {"GIT_INDEX_FILE": str(alt_index)}):
                found = scan_staged(repo, load_default_rules(), Allowlist()).findings
        self.assertEqual([(f.path, f.rule_id) for f in found], [("extra.txt", "github-token")])

    @unittest.skipIf(os.name == "nt", "POSIX trailing-space paths")
    def test_repo_root_with_trailing_space_not_stripped(self) -> None:
        secret = aws_access_key_id()
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            twin = base / "proj"
            spaced = base / "proj "
            for repo in (twin, spaced):
                repo.mkdir()
                git(repo, "init", "-b", "main")
            (twin / "twin.txt").write_text(secret + "\n", encoding="utf-8")
            git(twin, "add", ".")
            (spaced / "spaced.txt").write_text("clean\n", encoding="utf-8")
            git(spaced, "add", ".")

            self.assertEqual(os.fsencode(git_root(spaced)), os.fsencode(spaced))
            self.assertEqual(scan_staged(spaced, load_default_rules(), Allowlist()).findings, [])
            twin_found = scan_staged(twin, load_default_rules(), Allowlist()).findings
            self.assertEqual([f.path for f in twin_found], ["twin.txt"])

    @unittest.skipIf(os.name == "nt", "POSIX byte-path semantics")
    def test_non_utf8_repo_root_and_file_paths(self) -> None:
        secret = aws_access_key_id()
        with TemporaryDirectory() as tmp:
            raw_repo = os.fsencode(tmp) + b"/bad\xffrepo"
            os.mkdir(raw_repo)
            repo = Path(os.fsdecode(raw_repo))
            git(repo, "init", "-b", "main")
            with open(raw_repo + b"/bad\xffname.txt", "wb") as handle:
                handle.write((secret + "\n").encode("ascii"))
            (repo / "endspace.txt ").write_text(secret + "\n", encoding="utf-8")
            git(repo, "add", ".")

            self.assertEqual(os.fsencode(git_root(repo)), raw_repo)
            rules = load_default_rules()
            staged = scan_staged(repo, rules, Allowlist())
            self.assertEqual(len(staged.findings), 2)
            self.assertTrue(any(f.path == "endspace.txt " for f in staged.findings))
            git(repo, "commit", "-m", "non-utf8 paths")
            history = scan_history(repo, rules, Allowlist())
            self.assertEqual(len(history.findings), 2)
            for finding in history.findings:
                finding.path.encode("utf-8")


class GitUtilEdgeTests(unittest.TestCase):
    def test_staged_diff_empty_history_and_error_fallbacks(self) -> None:
        cases = [
            (128, "fatal: your current branch 'main' does not have any commits yet", "", ""),
            (128, "", "fatal: ambiguous argument 'HEAD': unknown revision", ""),
            (128, "fatal: BAD REVISION 'HEAD'", "", ""),
            (1, "", "custom diff failure", "custom diff failure"),
            (1, "  fatal: disk error  \n", "ignored stdout", "fatal: disk error"),
            (1, "", "", "git diff --cached failed"),
        ]
        with mock.patch("leakwright.gitutil._ensure_git"), mock.patch("leakwright.gitutil._run") as run_mock:
            for code, stderr, stdout, expected_error in cases:
                with self.subTest(code=code, stderr=stderr, stdout=stdout):
                    run_mock.return_value = subprocess.CompletedProcess([], code, stdout, stderr)
                    if expected_error:
                        with self.assertRaises(LeakwrightError) as caught:
                            staged_diff(Path.cwd())
                        self.assertEqual(str(caught.exception), expected_error)
                    else:
                        self.assertEqual(staged_diff(Path.cwd()), "")

    def test_iter_commit_messages_parsing_empty_history_and_failures(self) -> None:
        sha_one = "a" * 40
        sha_two = "b" * 40
        body = f"{sha_one}\0subject one\n\nbody two\0\n{sha_two}\0second subject\0\n"
        with mock.patch("leakwright.gitutil._ensure_git"), mock.patch("leakwright.gitutil._run") as run_mock:
            run_mock.return_value = subprocess.CompletedProcess([], 0, body, "")
            self.assertEqual(
                list(iter_commit_messages(Path.cwd())),
                [(sha_one, "subject one\n\nbody two"), (sha_two, "second subject")],
            )

            for stderr in (
                "fatal: your current branch 'main' does not have any commits yet",
                "fatal: ambiguous argument 'HEAD': unknown revision",
                "fatal: BAD REVISION 'HEAD'",
            ):
                with self.subTest(stderr=stderr):
                    run_mock.return_value = subprocess.CompletedProcess([], 128, "", stderr)
                    self.assertEqual(list(iter_commit_messages(Path.cwd())), [])

            run_mock.return_value = subprocess.CompletedProcess([], 128, "", "fatal: bad object deadbeef\n")
            with self.assertRaises(LeakwrightError) as caught:
                list(iter_commit_messages(Path.cwd()))
            self.assertEqual(str(caught.exception), "fatal: bad object deadbeef")

            run_mock.return_value = subprocess.CompletedProcess([], 2, "", "")
            with self.assertRaises(LeakwrightError) as caught:
                list(iter_commit_messages(Path.cwd()))
            self.assertEqual(str(caught.exception), "git log failed")

    def test_history_lines_stream_bytes_and_exit_paths(self) -> None:
        class FakePopen:
            def __init__(self, out: bytes = b"", err: bytes = b"", rc: int = 0) -> None:
                self.stdout = io.BytesIO(out)
                self.stderr = io.BytesIO(err)
                self._rc = rc
                self.waited = False

            def wait(self) -> int:
                self.waited = True
                return self._rc

        def assert_cleaned(proc: FakePopen) -> None:
            self.assertTrue(proc.waited)
            self.assertTrue(proc.stdout.closed)
            self.assertTrue(proc.stderr.closed)

        with mock.patch("leakwright.gitutil._ensure_git"):
            with mock.patch("leakwright.gitutil.subprocess.Popen", side_effect=OSError(errno.ENOENT, "no git")):
                with self.assertRaises(LeakwrightError) as caught:
                    list(_history_lines(Path.cwd()))
            self.assertIn("cannot run git: no git", str(caught.exception))
            self.assertIsInstance(caught.exception.__cause__, OSError)

            normal = FakePopen(b"line one\rstill line\n\xff\xfe\n", b"", 0)
            with mock.patch("leakwright.gitutil.subprocess.Popen", return_value=normal):
                self.assertEqual(list(_history_lines(Path.cwd())), ["line one\rstill line\n", "\ufffd\ufffd\n"])
            assert_cleaned(normal)

            partial = FakePopen(b"only line\n", b"", 0)
            with mock.patch("leakwright.gitutil.subprocess.Popen", return_value=partial):
                gen = _history_lines(Path.cwd())
                self.assertEqual(next(gen), "only line\n")
                gen.close()
            assert_cleaned(partial)

            empty_hist = FakePopen(b"", b"fatal: ambiguous argument 'HEAD': unknown revision", 1)
            with mock.patch("leakwright.gitutil.subprocess.Popen", return_value=empty_hist):
                self.assertEqual(list(_history_lines(Path.cwd())), [])
            assert_cleaned(empty_hist)

            corrupt = FakePopen(b"", b"fatal: corrupt packfile\n", 4)
            with mock.patch("leakwright.gitutil.subprocess.Popen", return_value=corrupt):
                with self.assertRaises(LeakwrightError) as caught:
                    list(_history_lines(Path.cwd()))
            self.assertEqual(str(caught.exception), "fatal: corrupt packfile")
            assert_cleaned(corrupt)

            silent_fail = FakePopen(b"", b"", 3)
            with mock.patch("leakwright.gitutil.subprocess.Popen", return_value=silent_fail):
                with self.assertRaises(LeakwrightError) as caught:
                    list(_history_lines(Path.cwd()))
            self.assertEqual(str(caught.exception), "git log -p failed with exit 3")
            assert_cleaned(silent_fail)

    def test_iter_history_diffs_commit_header_validation(self) -> None:
        lines = [
            "preamble before any commit\n",
            "COMMIT 123456\n",
            f"COMMIT {'a' * 7}\n",
            "+first\n",
            "COMMIT not-a-valid-hash\n",
            "+second\n",
            f"COMMIT {'B' * 40}\r\n",
            "+third\r\n",
            f"COMMIT {'c' * 7}\n",
        ]
        with mock.patch("leakwright.gitutil._history_lines", return_value=iter(lines)):
            result = list(iter_history_diffs(Path.cwd()))
        self.assertEqual(result, [
            ("a" * 7, "+first\nCOMMIT not-a-valid-hash\n+second\n"),
            ("B" * 40, "+third\r\n"),
            ("c" * 7, ""),
        ])

    def test_git_env_and_ensure_git_version_failure(self) -> None:
        with mock.patch.dict(os.environ, {
            "GIT_DIR": "injected-git-dir",
            "GIT_WORK_TREE": "injected-work-tree",
            "GIT_COMMON_DIR": "injected-common-dir",
        }):
            env = _git_env()
            self.assertNotIn("GIT_DIR", env)
            self.assertNotIn("GIT_WORK_TREE", env)
            self.assertNotIn("GIT_COMMON_DIR", env)
            self.assertEqual(env["GIT_NO_LAZY_FETCH"], "1")
            self.assertEqual(env["LC_ALL"], "C")
            self.assertEqual(os.environ["GIT_DIR"], "injected-git-dir")

        failed = subprocess.CompletedProcess(["git", "--version"], 1, b"", b"permission denied")
        with mock.patch("leakwright.gitutil._run_bytes", return_value=failed):
            with self.assertRaises(LeakwrightError) as caught:
                git_root(Path.cwd())
        self.assertEqual(str(caught.exception), "git is not installed or not on PATH")

    def test_hooks_directory_resolves_relative_git_output(self) -> None:
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            proc = subprocess.CompletedProcess(["git"], 0, b".git/custom-hooks\n", b"")
            with mock.patch("leakwright.gitutil._run_bytes", return_value=proc):
                resolved = hooks_directory(repo)
            self.assertEqual(resolved, (repo.resolve() / ".git" / "custom-hooks").resolve())
            self.assertTrue(resolved.is_absolute())

    def test_git_unquote_unknown_and_trailing_escapes(self) -> None:
        self.assertEqual(_git_unquote('"\\303\\244\\7\\12x"'), "\u00e4\x07\nx")
        self.assertEqual(_git_unquote('"a\\qb\\z"'), "aqbz")
        trailing = '"' + "abc" + "\\" + '"'
        self.assertEqual(_git_unquote(trailing), "abc\\")

    def test_history_conflict_resolution_merge_scans_combined_diff(self) -> None:
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-b", "main")
            target = repo / "conflict.txt"
            target.write_text("top\nbase\nbottom\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "base")

            git(repo, "checkout", "-b", "side")
            target.write_text("top\nside line\nbottom\n", encoding="utf-8")
            git(repo, "commit", "-am", "side")
            git(repo, "checkout", "main")
            target.write_text("top\nmain line\nbottom\n", encoding="utf-8")
            git(repo, "commit", "-am", "main")

            git(repo, "merge", "side", check=False)
            target.write_text(
                "top\n" + aws_access_key_id() + "\n" + github_token() + "\nbottom\n",
                encoding="utf-8",
            )
            git(repo, "add", "conflict.txt")
            git(repo, "commit", "-m", "resolve merge")
            merge_sha = git(repo, "rev-parse", "HEAD").stdout.strip()

            result = scan_history(repo, load_default_rules(), Allowlist())

        self.assertEqual(result.errors, [])
        self.assertEqual(
            {(f.path, f.line, f.rule_id) for f in result.findings},
            {
                ("conflict.txt", 2, "aws-access-key-id"),
                ("conflict.txt", 3, "github-token"),
            },
        )
        self.assertTrue(result.findings)
        self.assertTrue(all(f.commit == merge_sha for f in result.findings))


if __name__ == "__main__":
    unittest.main()
