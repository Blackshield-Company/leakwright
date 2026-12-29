import unittest
from dataclasses import replace

from leakwright.models import Finding, ScanResult


def make_finding(**overrides) -> Finding:
    fields = {
        "rule_id": "rule-a",
        "description": "Description text",
        "severity": "high",
        "path": "src/app.txt",
        "line": 3,
        "column": 5,
        "end_line": 3,
        "end_column": 25,
        "secret": "top-" + "secret-value",
    }
    fields.update(overrides)
    return Finding(**fields)


class ModelTests(unittest.TestCase):
    def test_finding_identity_fields_and_none_commit_normalization(self) -> None:
        base = make_finding()
        self.assertEqual(base.identity(), make_finding(commit="").identity())
        self.assertEqual(base.identity(), make_finding(commit=None).identity())

        for change in (
            {"commit": "abc123"},
            {"path": "src/other.txt"},
            {"line": 4},
            {"column": 6},
            {"end_line": 4},
            {"end_column": 26},
            {"rule_id": "rule-b"},
            {"secret": base.secret + "-x"},
        ):
            with self.subTest(change=change):
                self.assertNotEqual(base.identity(), replace(base, **change).identity())

        self.assertEqual(base.identity(), replace(base, description="New text", severity="low").identity())

    def test_finding_repr_and_scan_result_default_isolation(self) -> None:
        finding = make_finding(commit="abc1234")
        self.assertEqual(
            repr(finding),
            "Finding(rule_id='rule-a', path='src/app.txt', line=3, column=5, commit='abc1234')",
        )
        self.assertNotIn(finding.secret, repr(finding))
        self.assertNotIn(finding.description, repr(finding))

        first = ScanResult()
        second = ScanResult()
        first.findings.append(finding)
        first.errors.append("err")
        first.warnings.append("warn")
        first.skipped.append("skip")
        first.files_scanned = 2

        self.assertEqual(second.findings, [])
        self.assertEqual(second.errors, [])
        self.assertEqual(second.warnings, [])
        self.assertEqual(second.skipped, [])
        self.assertEqual(second.files_scanned, 0)


if __name__ == "__main__":
    unittest.main()
