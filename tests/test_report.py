import json
import unittest

from leakwright.models import Finding
from leakwright.report import render
from leakwright.rules import load_default_rules
from leakwright.scanner import scan_text
from tests.support import aws_access_key_id, private_key


class ReportTests(unittest.TestCase):
    def test_formats_redact_secret(self) -> None:
        secret = aws_access_key_id()
        findings = scan_text(secret + "\n", load_default_rules(), path="app.py")
        self.assertEqual(len(findings), 1)
        for fmt in ("text", "json", "sarif"):
            rendered = render(findings, fmt, load_default_rules())
            self.assertNotIn(secret, rendered)
            self.assertIn("aws-access-key-id", rendered)
        payload = json.loads(render(findings, "json", load_default_rules()))
        self.assertEqual(payload["count"], 1)
        self.assertTrue(payload["findings"][0]["redacted"])
        self.assertIsNone(payload["findings"][0]["commit"])
        sarif = json.loads(render(findings, "sarif", load_default_rules()))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "aws-access-key-id")
        self.assertEqual(sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"], 1)
        self.assertNotIn("snippet", json.dumps(sarif["runs"][0]["results"]))

    def test_private_key_body_is_absent(self) -> None:
        secret = private_key()
        findings = scan_text(secret, load_default_rules(), path="id_rsa")
        rendered = render(findings, "text", load_default_rules())
        self.assertNotIn("KEYDATA", rendered)
        self.assertIn("private-key", rendered)

    def test_render_surrogate_paths_are_utf8_encodable(self) -> None:
        finding = Finding(
            rule_id="aws-access-key-id",
            description="desc\ud800here",
            severity="high",
            path="bad\udcffname.txt",
            line=1,
            column=1,
            end_line=1,
            end_column=21,
            secret=aws_access_key_id(),
            commit="abc123",
        )
        rules = load_default_rules()
        for fmt in ("text", "json", "sarif"):
            output = render([finding], fmt, rules)
            output.encode("utf-8")
            self.assertNotIn(aws_access_key_id(), output)
            if fmt != "text":
                json.loads(output)

    def test_text_report_escapes_control_characters_in_fields(self) -> None:
        secret = aws_access_key_id()
        finding = Finding(
            rule_id="rule\nid",
            description="desc\x1b[2J\nforged",
            severity="high",
            path="dir/evil\nleakwright: 0 findings.txt",
            line=1,
            column=1,
            end_line=1,
            end_column=21,
            secret=secret,
            commit="abc\r\n123",
        )
        rendered = render([finding], "text", load_default_rules())
        lines = rendered.splitlines()
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[-1], "leakwright: 1 finding")
        self.assertNotIn("\x1b", rendered)
        self.assertIn("\\n", lines[0])
        self.assertNotIn(secret, rendered)

    def test_json_and_sarif_escaping_and_code_point_columns(self) -> None:
        secret = aws_access_key_id()
        rules = load_default_rules()
        path = 'dir/a#b?c%d "x".txt'
        findings = scan_text("😀 " + secret, rules, path=path)
        self.assertEqual(len(findings), 1)
        sarif = json.loads(render(findings, "sarif", rules))
        run = sarif["runs"][0]
        self.assertEqual(run["columnKind"], "unicodeCodePoints")
        region = run["results"][0]["locations"][0]["physicalLocation"]["region"]
        self.assertEqual(region["startColumn"], 3)
        self.assertEqual(region["endColumn"], 23)
        self.assertEqual(
            run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "dir/a%23b%3Fc%25d%20%22x%22.txt",
        )

        special = Finding(
            rule_id='r"\\\n',
            description="d\t\x00é",
            severity="high",
            path='p"\\name.txt',
            line=1,
            column=1,
            end_line=1,
            end_column=2,
            secret=secret,
            commit='c"\n',
        )
        payload = json.loads(render([special], "json", rules))
        item = payload["findings"][0]
        self.assertEqual(item["rule_id"], special.rule_id)
        self.assertEqual(item["description"], special.description)
        self.assertEqual(item["path"], special.path)
        self.assertEqual(item["commit"], special.commit)


if __name__ == "__main__":
    unittest.main()
