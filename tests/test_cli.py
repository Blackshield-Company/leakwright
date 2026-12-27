import json
import subprocess
import sys
import unittest
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import redirect_stderr, redirect_stdout

from leakwright import __version__
from leakwright.cli import main
from tests.support import ROOT, aws_access_key_id, git


def run_main(argv: list[str]) -> tuple[int, str, str]:
    stdout = StringIO()
    stderr = StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


class CliTests(unittest.TestCase):
    def test_version_and_metadata(self) -> None:
        code, out, err = run_main(["version"])
        self.assertEqual(code, 0, err)
        self.assertIn(__version__, out)
        self.assertEqual(__version__, "1.1.0")
        project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('version = "1.1.0"', project)
        funding = (ROOT / ".github" / "FUNDING.yml").read_text(encoding="utf-8")
        self.assertEqual(funding, "github: synthalorian\nko_fi: synthalorian\n")

    def test_scan_exit_codes_and_json(self) -> None:
        secret = aws_access_key_id()
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.txt").write_text(secret + "\n", encoding="utf-8")
            code, out, err = run_main(["scan", str(root), "--format", "json"])
            self.assertEqual(code, 1, err)
            self.assertNotIn(secret, out)
            payload = json.loads(out)
            self.assertEqual(payload["count"], 1)
            self.assertEqual(payload["findings"][0]["rule_id"], "aws-access-key-id")
            quiet, quiet_out, _ = run_main(["scan", str(root), "--quiet"])
            self.assertEqual(quiet, 1)
            self.assertEqual(quiet_out, "")
            report = root / "report.json"
            written, _, write_err = run_main(["scan", str(root), "-f", "json", "-o", str(report)])
            self.assertEqual(written, 1)
            self.assertNotIn(secret, report.read_text(encoding="utf-8"))
            self.assertIn("wrote report", write_err)
            (root / "app.txt").write_text("clean\n", encoding="utf-8")
            clean, _, _ = run_main(["scan", str(root)])
            self.assertEqual(clean, 0)

    def test_errors(self) -> None:
        with TemporaryDirectory() as tmp:
            missing = str(Path(tmp) / "missing")
            code, _, err = run_main(["scan", missing])
            self.assertEqual(code, 2)
            self.assertIn("does not exist", err)
            code, _, err = run_main(["scan", "--staged", tmp])
            self.assertEqual(code, 2)
            self.assertIn("not a git repository", err)
            bad = Path(tmp) / "rules.json"
            bad.write_text("{", encoding="utf-8")
            code, _, err = run_main(["scan", tmp, "--rules", str(bad)])
            self.assertEqual(code, 2)
            self.assertIn("invalid rules JSON", err)
        code, _, err = run_main(["scan", "--staged", "--history"])
        self.assertEqual(code, 2)
        self.assertIn("mutually exclusive", err)
        code, _, err = run_main([])
        self.assertEqual(code, 2)
        self.assertIn("usage", err.lower())

    def test_module_entrypoint(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "leakwright", "version"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("1.1.0", proc.stdout)

    def test_history_flag_on_temp_repo(self) -> None:
        secret = aws_access_key_id()
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-b", "main")
            (repo / "app.txt").write_text(secret + "\n", encoding="utf-8")
            git(repo, "add", "app.txt")
            git(repo, "commit", "-m", "seed")
            code, out, err = run_main(["scan", "--history", "--format", "text", str(repo)])
        self.assertEqual(code, 1, err)
        self.assertIn("commit=", out)
        self.assertNotIn(secret, out)


if __name__ == "__main__":
    unittest.main()
