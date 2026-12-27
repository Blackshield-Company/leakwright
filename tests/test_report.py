import json
import unittest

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


if __name__ == "__main__":
    unittest.main()
