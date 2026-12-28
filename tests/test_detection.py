import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from leakwright.allowlist import Allowlist
from leakwright.rules import load_default_rules
from leakwright.scanner import scan_directory, scan_history, scan_staged, scan_text
from tests.support import git, github_token, high_entropy_value

# Built from parts, so no file here holds a string that looks like a real key.
LONG = high_entropy_value()
SHORT = LONG[:12]


def fill(length: int) -> str:
    return (LONG * 8)[:length]


class DetectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rules = load_default_rules()

    def _ids(self, text: str, path: str) -> set[str]:
        return {item.rule_id for item in scan_text(text, self.rules, path=path)}

    def test_service_keys(self) -> None:
        cases = {
            "openai-api-key": "sk-" + "proj-" + fill(48),
            "anthropic-api-key": "sk-" + "ant-api03-" + fill(90),
            "google-api-key": "AI" + "za" + fill(35),
            "gitlab-token": "gl" + "pat-" + fill(20),
            "npm-token": "np" + "m_" + fill(36),
            "pypi-token": "py" + "pi-" + fill(80),
            "huggingface-token": "h" + "f_" + fill(34),
            "sendgrid-api-key": "S" + "G." + fill(22) + "." + fill(43),
            "slack-webhook": "https://hooks.slack" + ".com/services/T0000/B0000/" + fill(24),
            "slack-token": "xa" + "pp-1-A000-000-" + fill(40),
            "discord-webhook": "https://discord.com/api" + "/webhooks/" + "1" * 18 + "/" + fill(68),
            "stripe-webhook-secret": "wh" + "sec_" + fill(32),
            "stripe-test-key": "rk_" + "test_" + fill(24),
            "azure-storage-key": "Account" + "Key=" + fill(86) + "==",
            "telegram-bot-token": "123456789" + ":A" + "A" + fill(33),
            "url-password": "postgres://app:" + fill(20) + "@db.example.com/x",
            "authorization-header": "Authorization" + ": Bearer " + fill(40),
            "private-key": "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----",
            "aws-secret-access-key": '"SecretAccess' + 'Key": "' + fill(40) + '"',
        }
        for rule_id, text in cases.items():
            with self.subTest(rule_id=rule_id):
                self.assertIn(rule_id, self._ids(text, "a.txt"))

    def test_passwords(self) -> None:
        name = "pass" + "word"
        cases = [
            (".env", f"DB_{name.upper()}={LONG}", "generic-unquoted"),
            ("app.yaml", f"  {name}: {LONG}", "generic-unquoted"),
            (".env", "JWT_SECRET" + "=" + "0f3a9c5e7b1d2846" * 2, "generic-unquoted"),
            ("a.ts", f'const db{name.title()} = "{SHORT}";', "generic-password"),
            ("a.py", f'{name} = "purple monkey dishwasher lamp"', "generic-high-entropy"),
            ("a.js", "myApiToken" + f" = '{LONG}'", "generic-high-entropy"),
        ]
        for path, text, rule_id in cases:
            with self.subTest(text=text):
                self.assertIn(rule_id, self._ids(text, path))

    def test_harmless_lines(self) -> None:
        lines = [
            'token = "process.env.GITHUB_TOKEN"',
            'token = os.environ["GITHUB_TOKEN"]',
            'password = "Please enter your password"',
            'password = "must be at least eight characters"',
            'token_url = "https://example.com/oauth/token"',
            'password = "${{ secrets.DB_PASSWORD }}"',
            "PASSWORD=${DB_PASSWORD}",
            'secret: "btn btn-primary btn-large"',
            'api_key = "your-api-key-goes-here"',
            "postgres://user:password@localhost/db",
            "postgres://app:{db_password}@db.example.com/app",
            "postgres://{user}:{password}@db.example.com/app",
            'api_key = "{api_key_value_placeholder}"',
            "mfa.some_function_name_here_long()",
            "AKIA" + "IOSFODNN7EXAMPLE",
            'commit = "0f3a9c5e7b1d28460f3a9c5e7b1d28460f3a9c5e"',
        ]
        for line in lines:
            with self.subTest(line=line):
                self.assertEqual(self._ids(line, "a.txt"), set())

    def test_unquoted_code_is_not_flagged(self) -> None:
        self.assertEqual(self._ids("password = readInput2(prompt)\ntoken = user2.session9", "a.py"), set())

    def test_long_repeated_input_is_fast(self) -> None:
        for text in ("ey" + "J", "password=", "a://", "password_"):
            with self.subTest(text=text):
                start = time.monotonic()
                scan_text(text * 50_000, self.rules)
                self.assertLess(time.monotonic() - start, 10)


class CoverageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rules = load_default_rules()

    def test_github_folder_utf16_and_size_warning(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".github").mkdir()
            (root / ".github" / "ci.yml").write_text(github_token(), encoding="utf-8")
            (root / "wide.txt").write_text(github_token(), encoding="utf-16")
            (root / "big.log").write_text("x" * 5000, encoding="utf-8")
            result = scan_directory(root, self.rules, Allowlist(), max_bytes=4000)
        self.assertEqual({item.path for item in result.findings}, {".github/ci.yml", "wide.txt"})
        self.assertEqual(len(result.warnings), 1)
        self.assertIn("big.log", result.warnings[0])

    def test_merge_commit_and_message(self) -> None:
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-b", "main")
            for branch, name in (("main", "a"), ("side", "b"), ("main", "c")):
                git(repo, "checkout", "-B" if name == "a" else "-b" if name == "b" else "-q", branch)
                (repo / name).write_text("one\n", encoding="utf-8")
                git(repo, "add", ".")
                git(repo, "commit", "-m", name)
            git(repo, "merge", "--no-commit", "--no-ff", "side")
            (repo / "extra.txt").write_text("one\n" + github_token() + "\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "merge")
            git(repo, "commit", "--allow-empty", "-m", "note " + github_token())
            found = scan_history(repo, self.rules, Allowlist()).findings
        self.assertEqual({(item.path, item.line) for item in found}, {("extra.txt", 2), ("COMMIT_MESSAGE", 1)})

    def test_staged_line_with_odd_breaks_and_no_prefix(self) -> None:
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-b", "main")
            git(repo, "config", "diff.noprefix", "true")
            (repo / "b").mkdir()
            (repo / "b" / "k.txt").write_bytes(b"one\n\x0ctwo\r" + github_token().encode() + b"\n")
            git(repo, "add", ".")
            found = scan_staged(repo, self.rules, Allowlist()).findings
        self.assertEqual([item.path for item in found], ["b/k.txt"])


if __name__ == "__main__":
    unittest.main()
