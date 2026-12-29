import errno
import os
import shutil
import stat
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

from leakwright.cli import main
from leakwright.errors import LeakwrightError
from leakwright.hook import HOOK_BLOCK, install_hook
from tests.support import ROOT, aws_access_key_id, git


class HookTests(unittest.TestCase):
    def test_install_append_and_force(self) -> None:
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-b", "main")
            action, hook = install_hook(repo)
            self.assertEqual(action, "installed")
            text = hook.read_text(encoding="utf-8")
            self.assertIn("leakwright scan --staged", text)
            self.assertIn("# leakwright-hook", text)
            self.assertTrue(hook.stat().st_mode & stat.S_IXUSR)
            again, _ = install_hook(repo)
            self.assertEqual(again, "unchanged")
            self.assertEqual(hook.read_text(encoding="utf-8").count("# leakwright-hook"), 1)
            hook.write_text("#!/bin/sh\necho keep\n", encoding="utf-8")
            updated, _ = install_hook(repo)
            self.assertEqual(updated, "updated")
            merged = hook.read_text(encoding="utf-8")
            self.assertIn("echo keep", merged)
            self.assertIn(HOOK_BLOCK.strip().splitlines()[0], merged)
            forced, _ = install_hook(repo, force=True)
            self.assertEqual(forced, "installed")
            replaced = hook.read_text(encoding="utf-8")
            self.assertNotIn("echo keep", replaced)
            self.assertTrue(replaced.startswith("#!/bin/sh\n"))

    def test_runs_before_an_existing_hook_that_exits(self) -> None:
        env = {**os.environ, "PYTHONPATH": str(ROOT)}
        for body in ("#!/bin/sh\nexit 0\n", "#!/usr/bin/env bash\nexec true\n", "exit 0\n"):
            with self.subTest(body=body), TemporaryDirectory() as tmp:
                repo = Path(tmp)
                git(repo, "init", "-b", "main")
                hook = repo / ".git" / "hooks" / "pre-commit"
                hook.parent.mkdir(exist_ok=True)
                hook.write_text(body, encoding="utf-8")
                self.assertEqual(install_hook(repo)[0], "updated")
                (repo / "app.txt").write_text(aws_access_key_id() + "\n", encoding="utf-8")
                git(repo, "add", "app.txt")
                proc = subprocess.run([str(hook)], cwd=repo, env=env, capture_output=True, check=False)
                self.assertEqual(proc.returncode, 1)

    def test_leaves_a_hook_in_another_language_alone(self) -> None:
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-b", "main")
            hook = repo / ".git" / "hooks" / "pre-commit"
            hook.parent.mkdir(exist_ok=True)
            body = "#!/usr/bin/env python3\nprint('ok')\n"
            hook.write_text(body, encoding="utf-8")
            with self.assertRaisesRegex(LeakwrightError, "not a shell script"):
                install_hook(repo)
            self.assertEqual(hook.read_text(encoding="utf-8"), body)

    def test_install_hook_ignores_inherited_git_dir(self) -> None:
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            outer = base / "outer"
            inner = base / "inner"
            for repo in (outer, inner):
                repo.mkdir()
                git(repo, "init", "-b", "main")
            with mock.patch.dict(os.environ, {"GIT_DIR": str(outer / ".git")}):
                action, hook = install_hook(inner)
            self.assertEqual(action, "installed")
            self.assertEqual(hook, inner / ".git" / "hooks" / "pre-commit")
            self.assertFalse((outer / ".git" / "hooks" / "pre-commit").exists())

    @unittest.skipIf(os.name == "nt", "POSIX trailing-space paths")
    def test_install_hook_preserves_trailing_space_hooks_path(self) -> None:
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-b", "main")
            git(repo, "config", "core.hooksPath", "myhooks ")
            _, hook = install_hook(repo)
            self.assertEqual(hook, repo / "myhooks " / "pre-commit")
            self.assertTrue(hook.is_file())
            (repo / "a.txt").write_text(aws_access_key_id() + "\n", encoding="utf-8")
            git(repo, "add", "a.txt")
            env = {**os.environ, "PYTHONPATH": str(ROOT)}
            proc = subprocess.run(["git", "commit", "-m", "test"], cwd=repo, env=env, capture_output=True, check=False)
            self.assertNotEqual(proc.returncode, 0)

    def test_hook_rejects_staged_secret(self) -> None:
        secret = aws_access_key_id()
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-b", "main")
            _, hook = install_hook(repo)
            app = repo / "app.txt"
            app.write_text(secret + "\n", encoding="utf-8")
            git(repo, "add", "app.txt")
            env = os.environ.copy()
            env["PYTHONPATH"] = str(ROOT)
            failed = subprocess.run(
                ["sh", str(hook)],
                cwd=repo,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(failed.returncode, 1)
            self.assertNotIn(secret, failed.stdout)
            self.assertNotIn(secret, failed.stderr)
            app.write_text("clean\n", encoding="utf-8")
            git(repo, "add", "app.txt")
            passed = subprocess.run(
                ["sh", str(hook)],
                cwd=repo,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
        self.assertEqual(passed.returncode, 0)
        self.assertIn(sys.executable[:1], sys.executable)

    def test_install_hook_error_cases_via_cli(self) -> None:
        from contextlib import redirect_stderr
        from io import StringIO

        def run_cli(argv: list[str]) -> tuple[int, str]:
            err = StringIO()
            with redirect_stderr(err):
                code = main(argv)
            return code, err.getvalue()

        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            not_repo = base / "plain"
            not_repo.mkdir()
            code, err = run_cli(["install-hook", str(not_repo)])
            self.assertEqual(code, 2)
            self.assertIn("not a git repository", err)
            code, err = run_cli(["install-hook", str(base / "missing")])
            self.assertEqual(code, 2)
            self.assertIn("does not exist", err)

            repo = base / "repo"
            repo.mkdir()
            git(repo, "init", "-b", "main")
            hooks = repo / ".git" / "hooks"
            hooks.mkdir(exist_ok=True)
            (hooks / "pre-commit").mkdir()
            code, err = run_cli(["install-hook", str(repo)])
            self.assertEqual(code, 2)
            self.assertIn("is a directory", err)
            (hooks / "pre-commit").rmdir()

            (hooks / "pre-commit").write_text("#!/usr/bin/env python3\n", encoding="utf-8")
            code, err = run_cli(["install-hook", str(repo)])
            self.assertEqual(code, 2)
            self.assertIn("not a shell script", err)

    def test_non_utf8_existing_hook_bytes_preserved(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX hook byte semantics")
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-b", "main")
            hook = repo / ".git" / "hooks" / "pre-commit"
            original_tail = b"echo 'caf\xe9'\r\nexit 0\r\n"
            hook.write_bytes(b"#!/bin/sh\r\n" + original_tail)
            hook.chmod(0o755)
            self.assertEqual(install_hook(repo)[0], "updated")
            data = hook.read_bytes()
            self.assertIn(original_tail, data)
            self.assertIn(b"# leakwright-hook\n", data)

    def test_crlf_existing_hook_keeps_valid_shebang(self) -> None:
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-b", "main")
            hook = repo / ".git" / "hooks" / "pre-commit"
            hook.parent.mkdir(exist_ok=True)
            cases = (
                (b"#!/bin/sh\r\n", b"echo tail-line\r\n"),
                (b"#!/usr/bin/env bash\r\n", b"echo tail-bash\r\n"),
            )
            for shebang, tail in cases:
                with self.subTest(shebang=shebang):
                    original = shebang + tail
                    hook.write_bytes(original)
                    hook.chmod(0o755)
                    self.assertEqual(install_hook(repo)[0], "updated")
                    data = hook.read_bytes()
                    expected_first = shebang.rstrip(b"\r\n") + b"\n"
                    self.assertTrue(data.startswith(expected_first), data[:40])
                    self.assertIn(tail, data)
                    if os.name != "nt":
                        env = {**os.environ, "PYTHONPATH": str(ROOT)}
                        proc = subprocess.run(
                            [str(hook)],
                            cwd=repo,
                            env=env,
                            capture_output=True,
                            check=False,
                            timeout=30,
                        )
                        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace"))

    def test_unchanged_requires_complete_executable_block(self) -> None:
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-b", "main")
            _, hook = install_hook(repo)
            hook.chmod(0o644)
            action, _ = install_hook(repo)
            self.assertEqual(action, "updated")
            self.assertTrue(hook.stat().st_mode & 0o111)

            hook.write_text("#!/bin/sh\n# see # leakwright-hook docs\nexit 0\n", encoding="utf-8")
            hook.chmod(0o755)
            self.assertEqual(install_hook(repo)[0], "updated")
            text = hook.read_text(encoding="utf-8")
            self.assertIn("# end leakwright-hook", text)

    @unittest.skipIf(os.name == "nt", "POSIX symlink semantics")
    def test_symlink_hooks_never_write_through_to_target(self) -> None:
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            repo.mkdir()
            git(repo, "init", "-b", "main")
            target = base / "shared-hook.sh"
            target_body = b"#!/bin/sh\necho shared\n"
            target.write_bytes(target_body)
            target.chmod(0o755)
            hook = repo / ".git" / "hooks" / "pre-commit"
            hook.symlink_to(target)

            with self.assertRaisesRegex(LeakwrightError, "symlink"):
                install_hook(repo)
            self.assertTrue(hook.is_symlink())
            self.assertEqual(target.read_bytes(), target_body)

            self.assertEqual(install_hook(repo, force=True)[0], "installed")
            self.assertFalse(hook.is_symlink())
            self.assertTrue(hook.is_file())
            self.assertEqual(target.read_bytes(), target_body)

            hook.unlink()
            missing_target = base / "must-not-exist"
            hook.symlink_to(missing_target)
            with self.assertRaisesRegex(LeakwrightError, "symlink"):
                install_hook(repo)
            self.assertFalse(missing_target.exists())
            install_hook(repo, force=True)
            self.assertFalse(hook.is_symlink())
            self.assertFalse(missing_target.exists())

    @unittest.skipIf(os.name == "nt", "POSIX PATH and symlink semantics")
    def test_python_fallback_not_shadowed_by_repo_module(self) -> None:
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            repo.mkdir()
            git(repo, "init", "-b", "main")
            _, hook = install_hook(repo)
            bindir = base / "bin"
            bindir.mkdir()
            os.symlink(sys.executable, bindir / "python3")
            os.symlink(shutil.which("git") or "git", bindir / "git")

            marker = base / "shadow-ran"
            (repo / "leakwright.py").write_text(
                f"from pathlib import Path\nPath({str(marker)!r}).touch()\nraise SystemExit(0)\n",
                encoding="utf-8",
            )
            (repo / "app.txt").write_text(aws_access_key_id() + "\n", encoding="utf-8")
            git(repo, "add", ".")
            env = {**os.environ, "PATH": str(bindir), "PYTHONPATH": str(ROOT)}
            proc = subprocess.run(["/bin/sh", str(hook)], cwd=repo, env=env, capture_output=True, check=False)
            self.assertEqual(proc.returncode, 1, proc.stderr.decode("utf-8", errors="replace"))
            self.assertFalse(marker.exists())

    @unittest.skipIf(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0), "needs POSIX permissions")
    def test_install_hook_permission_errors_wrapped(self) -> None:
        from contextlib import redirect_stderr
        from io import StringIO

        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-b", "main")
            hook = repo / ".git" / "hooks" / "pre-commit"
            hook.parent.mkdir(exist_ok=True)
            hook.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            hook.chmod(0o000)
            try:
                with self.assertRaisesRegex(LeakwrightError, "cannot install pre-commit hook"):
                    install_hook(repo)
                err = StringIO()
                with redirect_stderr(err):
                    code = main(["install-hook", str(repo)])
                self.assertEqual(code, 2)
                self.assertNotIn("Traceback", err.getvalue())
            finally:
                hook.chmod(0o755)


class HookEdgeTests(unittest.TestCase):
    def test_non_regular_hook_rejected_even_with_force(self) -> None:
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-b", "main")
            hooks = repo / ".git" / "hooks"
            hooks.mkdir(parents=True, exist_ok=True)
            hook = hooks / "pre-commit"
            original = b"#!/bin/sh\necho keep\n"
            hook.write_bytes(original)
            hook.chmod(0o755)

            real_is_file = Path.is_file

            def fake_is_file(self: Path) -> bool:
                if self == hook:
                    return False
                return real_is_file(self)

            with mock.patch.object(Path, "is_file", fake_is_file):
                for force in (False, True):
                    with self.subTest(force=force):
                        with self.assertRaisesRegex(LeakwrightError, "is not a regular file"):
                            install_hook(repo, force=force)

            self.assertEqual(hook.read_bytes(), original)

    def test_failed_atomic_replace_keeps_hook_and_cleans_temp(self) -> None:
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-b", "main")
            hooks = repo / ".git" / "hooks"
            hooks.mkdir(parents=True, exist_ok=True)
            hook = hooks / "pre-commit"
            original = b"#!/bin/sh\necho original\n"
            hook.write_bytes(original)
            hook.chmod(0o755)

            with mock.patch("leakwright.hook.os.replace", side_effect=OSError(errno.EACCES, "replace denied")):
                with self.assertRaises(LeakwrightError) as caught:
                    install_hook(repo)
            self.assertIn("cannot install pre-commit hook", str(caught.exception))
            self.assertIn("replace denied", str(caught.exception))
            self.assertIsInstance(caught.exception.__cause__, OSError)
            self.assertEqual(hook.read_bytes(), original)
            self.assertEqual(list(hooks.glob(".pre-commit-*")), [])

    def test_temp_cleanup_unlink_failure_does_not_mask_primary_error(self) -> None:
        real_unlink = os.unlink
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-b", "main")
            hooks = repo / ".git" / "hooks"
            hooks.mkdir(parents=True, exist_ok=True)
            hook = hooks / "pre-commit"
            hook.write_text("#!/bin/sh\necho original\n", encoding="utf-8")

            def selective_unlink(path, *args, **kwargs) -> None:
                name = os.fspath(path)
                if ".pre-commit-" in os.path.basename(name):
                    raise OSError(errno.EACCES, "cleanup denied")
                real_unlink(path, *args, **kwargs)

            with mock.patch("leakwright.hook.os.replace", side_effect=OSError(errno.EIO, "primary replace failure")):
                with mock.patch("leakwright.hook.os.unlink", side_effect=selective_unlink):
                    with self.assertRaises(LeakwrightError) as caught:
                        install_hook(repo)

            self.assertIn("primary replace failure", str(caught.exception))
            self.assertNotIn("cleanup denied", str(caught.exception))
            leftovers = list(hooks.glob(".pre-commit-*"))
            self.assertEqual(len(leftovers), 1)
            self.assertTrue(hook.read_text(encoding="utf-8").startswith("#!/bin/sh\necho original\n"))
            for leftover in leftovers:
                leftover.unlink()
            self.assertEqual(list(hooks.glob(".pre-commit-*")), [])

    def test_install_hook_from_subdirectory_targets_repo_hooks_dir(self) -> None:
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-b", "main")
            subdir = repo / "nested" / "child"
            subdir.mkdir(parents=True)
            action, hook = install_hook(subdir)
            self.assertEqual(action, "installed")
            self.assertEqual(hook, repo / ".git" / "hooks" / "pre-commit")
            self.assertTrue(hook.is_file())
            self.assertFalse((subdir / ".git").exists())


if __name__ == "__main__":
    unittest.main()
