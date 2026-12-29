import json
import os
import subprocess
import sys
import unittest
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import redirect_stderr, redirect_stdout

from leakwright import __version__
from leakwright.cli import main
from tests.support import ROOT, aws_access_key_id, github_token, git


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
        for args_list in (["--help"], ["--version"], ["scan", "--help"]):
            code, _, _ = run_main(list(args_list))
            self.assertEqual(code, 0, args_list)
        code, _, _ = run_main(["unknown-cmd"])
        self.assertEqual(code, 2)
        for extra in (["--help"], ["version"]):
            proc = subprocess.run(
                [sys.executable, "-m", "leakwright", *extra],
                cwd=ROOT,
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
        proc = subprocess.run(
            [sys.executable, "-m", "leakwright", "scan", ".", "--entropy-threshold=-inf"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("entropy threshold", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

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

    def test_output_write_errors_exit_2_without_traceback(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "clean.txt").write_text("clean\n", encoding="utf-8")
            out_dir = root / "adir"
            out_dir.mkdir()
            file_parent = root / "plainfile"
            file_parent.write_text("x", encoding="utf-8")

            for dest, expected in (
                (str(out_dir), "cannot write report"),
                (str(root / "missing-parent" / "r.json"), "output directory does not exist"),
                (str(file_parent / "r.json"), "cannot write report"),
            ):
                with self.subTest(dest=dest):
                    code, out, err = run_main(["scan", str(root), "-o", dest])
                    self.assertEqual(code, 2)
                    self.assertEqual(out, "")
                    self.assertIn(expected, err)
                    self.assertNotIn("Traceback", err)

    def test_invalid_numeric_flags_and_missing_option_files_exit_2(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text("clean\n", encoding="utf-8")
            for value in ("inf", "-inf", "nan", "-1"):
                code, _, err = run_main(["scan", str(root), f"--entropy-threshold={value}"])
                self.assertEqual(code, 2, value)
                self.assertIn("entropy threshold", err)
            code, _, _ = run_main(["scan", str(root), "--entropy-threshold", "-inf"])
            self.assertEqual(code, 2)
            for value in ("0", "-5"):
                code, _, err = run_main(["scan", str(root), "--max-bytes", value])
                self.assertEqual(code, 2)
                self.assertIn("max-bytes", err)
            code, _, err = run_main(["scan", str(root), "--rules", str(root / "no.json")])
            self.assertEqual(code, 2)
            self.assertIn("rules file not found", err)
            code, _, err = run_main(["scan", str(root), "--allowlist", str(root / "no.ignore")])
            self.assertEqual(code, 2)
            self.assertIn("allowlist not found", err)
            code, _, err = run_main(["scan", str(root / "a.txt"), "--staged"])
            self.assertEqual(code, 2)
            self.assertIn("require a directory", err)

    @unittest.skipIf(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0), "needs POSIX permissions")
    def test_unreadable_files_and_exit_codes(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            locked = root / "locked.txt"
            locked.write_text("clean\n", encoding="utf-8")
            locked.chmod(0o000)
            try:
                code, _, err = run_main(["scan", str(root)])
                self.assertEqual(code, 2)
                self.assertIn("unreadable: locked.txt", err)
                (root / "leak.txt").write_text(aws_access_key_id() + "\n", encoding="utf-8")
                code, out, err = run_main(["scan", str(root)])
                self.assertEqual(code, 1)
                self.assertIn("unreadable: locked.txt", err)
                self.assertIn("aws-access-key-id", out)
            finally:
                locked.chmod(0o644)

    @unittest.skipIf(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0), "needs POSIX permissions")
    def test_unsearchable_parent_paths_exit_2_without_traceback(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "clean.txt").write_text("clean\n", encoding="utf-8")
            locked = root / "locked"
            locked.mkdir()
            (locked / "target.txt").write_text("clean\n", encoding="utf-8")
            (locked / "rules.json").write_text("[]\n", encoding="utf-8")
            (locked / "allow.ignore").write_text("\n", encoding="utf-8")
            locked.chmod(0o000)
            try:
                cases = (
                    ["scan", str(locked / "target.txt")],
                    ["scan", str(root), "--rules", str(locked / "rules.json")],
                    ["scan", str(root), "--allowlist", str(locked / "allow.ignore")],
                    ["scan", str(root), "-o", str(locked / "sub" / "report.json")],
                    ["install-hook", str(locked / "sub")],
                )
                for argv in cases:
                    with self.subTest(argv=argv):
                        code, out, err = run_main(argv)
                        self.assertEqual(code, 2)
                        self.assertEqual(out, "")
                        self.assertTrue(err.startswith("leakwright:"), err)
                        self.assertIn(str(locked), err)
                        self.assertNotIn("Traceback", err)
            finally:
                locked.chmod(0o755)

    @unittest.skipIf(os.name == "nt", "POSIX byte filenames")
    def test_non_utf8_filename_all_formats_and_files(self) -> None:
        secret = aws_access_key_id()
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw_path = os.fsencode(root) + b"/bad\xffname.txt"
            with open(raw_path, "wb") as handle:
                handle.write((secret + "\n").encode("ascii"))

            for fmt in ("text", "json", "sarif"):
                code, out, err = run_main(["scan", str(root), "-f", fmt])
                self.assertEqual(code, 1, err)
                self.assertNotIn(secret, out)
                out.encode("utf-8")
                dest = root / f"report.{fmt}"
                code, stdout, err = run_main(["scan", str(root), "-f", fmt, "-o", str(dest)])
                self.assertEqual(code, 1, err)
                self.assertEqual(stdout, "")
                saved = dest.read_text(encoding="utf-8")
                self.assertNotIn(secret, saved)
                if fmt != "text":
                    payload = json.loads(saved)
                    self.assertIn("runs" if fmt == "sarif" else "findings", payload)

            code, _, err = run_main(["scan", str(root), "--quiet"])
            self.assertEqual(code, 1, err)

            proc = subprocess.run(
                [sys.executable, "-m", "leakwright", "scan", str(root), "-f", "sarif"],
                cwd=ROOT,
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, proc.stderr)
            json.loads(proc.stdout.decode("utf-8"))
            self.assertIn("1 finding", proc.stderr.decode("utf-8"))

    def test_sarif_metadata_and_uri_encoding(self) -> None:
        from leakwright.report import render, summary_line
        from leakwright.rules import load_default_rules
        from leakwright.scanner import scan_text

        secret = github_token()
        rules = load_default_rules()
        path = "dir with space/üñî.txt"
        findings = scan_text("line\n" + secret + "\n", rules, path=path)
        self.assertTrue(findings)
        self.assertEqual(render(findings, "sarif", rules), render(findings, "sarif", rules))
        sarif = json.loads(render(findings, "sarif", rules))
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 1)
        result = results[0]
        rules_meta = sarif["runs"][0]["tool"]["driver"]["rules"]
        self.assertEqual(rules_meta[result["ruleIndex"]]["id"], result["ruleId"])
        loc = result["locations"][0]["physicalLocation"]
        self.assertEqual(loc["artifactLocation"]["uri"], "dir%20with%20space/%C3%BC%C3%B1%C3%AE.txt")
        self.assertEqual(loc["region"]["startLine"], 2)
        self.assertGreater(loc["region"]["endColumn"], loc["region"]["startColumn"])
        self.assertEqual(len(result["partialFingerprints"]["primaryLocationLineHash"]), 64)
        self.assertNotIn(secret, json.dumps(sarif))
        with self.assertRaises(ValueError):
            render(findings, "yaml", rules)
        self.assertEqual(summary_line(0), "leakwright: no findings")
        self.assertEqual(summary_line(1), "leakwright: 1 finding")
        self.assertEqual(summary_line(5), "leakwright: 5 findings")


if __name__ == "__main__":
    unittest.main()
