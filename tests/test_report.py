import json
import re
import unittest
from dataclasses import replace

from leakwright.models import Finding, Rule
from leakwright.redact import redact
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


    def test_sarif_levels_unknown_rules_and_commit_properties(self) -> None:
        cases = [
            ("r-crit", "critical", "error"),
            ("r-high", "high", "error"),
            ("r-err", "error", "error"),
            ("r-med", "medium", "warning"),
            ("r-mod", "moderate", "warning"),
            ("r-warn", "warning", "warning"),
            ("r-low", "low", "note"),
            ("r-info", "info", "note"),
            ("r-custom", "CUSTOM", "note"),
        ]
        rules = [
            Rule(id=rid, description="Rule " + rid, pattern="x", regex=re.compile("x"), severity=sev)
            for rid, sev, _ in cases
        ]
        secret = aws_access_key_id()
        findings = [
            Finding(
                rule_id=rid,
                description="Rule " + rid,
                severity=sev,
                path="src/file.txt",
                line=index + 1,
                column=1,
                end_line=index + 1,
                end_column=5,
                secret=secret,
                commit=("c" * 40 if index % 2 == 0 else None),
            )
            for index, (rid, sev, _) in enumerate(cases)
        ]
        findings.append(
            Finding(
                rule_id="external-rule",
                description="External",
                severity="HIGH",
                path="other.txt",
                line=1,
                column=1,
                end_line=1,
                end_column=4,
                secret=secret,
                commit="abc123",
            )
        )

        first = render(findings, "sarif", rules)
        self.assertEqual(first, render(findings, "sarif", rules))
        document = json.loads(first)
        run = document["runs"][0]
        driver_rules = run["tool"]["driver"]["rules"]
        results = run["results"]
        self.assertEqual(len(results), len(cases) + 1)

        for index, ((rid, sev, level), rule_meta, result) in enumerate(zip(cases, driver_rules, results)):
            with self.subTest(rule_id=rid):
                self.assertEqual(rule_meta["id"], rid)
                self.assertEqual(rule_meta["defaultConfiguration"]["level"], level)
                self.assertEqual(rule_meta["properties"]["severity"], sev)
                self.assertEqual(rule_meta["properties"]["tags"], ["security", "secret"])
                self.assertEqual(result["level"], level)
                self.assertEqual(result["ruleIndex"], index)
                self.assertEqual(result["properties"]["severity"], sev)
                self.assertTrue(result["properties"]["redacted"])
                if index % 2 == 0:
                    self.assertEqual(result["properties"]["commit"], "c" * 40)
                else:
                    self.assertNotIn("commit", result["properties"])
                self.assertEqual(len(result["partialFingerprints"]["primaryLocationLineHash"]), 64)

        external = results[-1]
        self.assertNotIn("ruleIndex", external)
        self.assertEqual(external["level"], "error")
        self.assertEqual(external["properties"]["commit"], "abc123")
        self.assertEqual(external["properties"]["severity"], "HIGH")

        base_fp = results[1]["partialFingerprints"]["primaryLocationLineHash"]
        changed = replace(findings[1], commit="def567")
        changed_sarif = json.loads(render([changed], "sarif", rules))
        changed_fp = changed_sarif["runs"][0]["results"][0]["partialFingerprints"]["primaryLocationLineHash"]
        self.assertNotEqual(base_fp, changed_fp)

    def test_text_escapes_exact_and_empty_documents(self) -> None:
        self.assertEqual(render([], "text", []), "leakwright: no findings\n")
        empty_json = json.loads(render([], "json", []))
        self.assertEqual(empty_json["count"], 0)
        self.assertEqual(empty_json["findings"], [])
        empty_sarif = json.loads(render([], "sarif", []))
        self.assertEqual(empty_sarif["runs"][0]["results"], [])
        self.assertEqual(empty_sarif["runs"][0]["tool"]["driver"]["rules"], [])

        secret = "Z9" + "aB3" * 7
        finding = Finding(
            rule_id="r1",
            description="a\tb\rc\x00d\x7fe\x85f\u2028g\u2029h",
            severity="low",
            path="p.txt",
            line=2,
            column=3,
            end_line=2,
            end_column=9,
            secret=secret,
            commit=None,
        )
        escaped = r"a\tb\rc\u0000d\u007fe\u0085f\u2028g\u2029h"
        expected = f"p.txt:2:3: r1: {escaped} [low] match={redact(secret)}\nleakwright: 1 finding\n"
        rendered = render([finding], "text", [])
        self.assertEqual(rendered, expected)
        self.assertEqual(rendered.count("\n"), 2)
        self.assertNotIn(secret, rendered)


if __name__ == "__main__":
    unittest.main()
