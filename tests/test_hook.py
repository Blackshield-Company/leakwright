import os
import stat
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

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


if __name__ == "__main__":
    unittest.main()
