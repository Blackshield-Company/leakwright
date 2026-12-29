from __future__ import annotations

import hashlib
import json
import re
from urllib.parse import quote

from leakwright import __version__
from leakwright.models import Finding, Rule
from leakwright.redact import redact


def render(findings: list[Finding], fmt: str, rules: list[Rule]) -> str:
    if fmt == "json":
        return render_json(findings)
    if fmt == "sarif":
        return render_sarif(findings, rules)
    if fmt == "text":
        return render_text(findings)
    raise ValueError(f"unsupported format: {fmt}")


def summary_line(count: int) -> str:
    if count == 0:
        return "leakwright: no findings"
    if count == 1:
        return "leakwright: 1 finding"
    return f"leakwright: {count} findings"


_SURROGATES_RE = re.compile(r"[\ud800-\udfff]")


def render_text(findings: list[Finding]) -> str:
    lines = [_format_finding(finding) for finding in findings]
    lines.append(summary_line(len(findings)))
    return _clean_str("\n".join(lines) + "\n")


def render_json(findings: list[Finding]) -> str:
    payload = {
        "tool": "leakwright",
        "version": __version__,
        "count": len(findings),
        "findings": [_finding_json(finding) for finding in findings],
    }
    return _clean_str(json.dumps(payload, indent=2, ensure_ascii=False)) + "\n"


def render_sarif(findings: list[Finding], rules: list[Rule]) -> str:
    rule_index = {rule.id: index for index, rule in enumerate(rules)}
    results = []
    for finding in findings:
        redacted = redact(finding.secret)
        result = {
            "ruleId": finding.rule_id,
            "level": _sarif_level(finding.severity),
            "message": {
                "text": f"{finding.description} (match {redacted})",
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": quote(_clean_str(finding.path), safe="/"),
                        },
                        "region": {
                            "startLine": finding.line,
                            "startColumn": finding.column,
                            "endLine": finding.end_line,
                            "endColumn": finding.end_column,
                        },
                    }
                }
            ],
            "partialFingerprints": {
                "primaryLocationLineHash": _fingerprint(finding, redacted),
            },
            "properties": {
                "severity": finding.severity,
                "redacted": True,
            },
        }
        if finding.rule_id in rule_index:
            result["ruleIndex"] = rule_index[finding.rule_id]
        if finding.commit:
            result["properties"]["commit"] = finding.commit
        results.append(result)
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "leakwright",
                        "version": __version__,
                        "rules": [_sarif_rule(rule) for rule in rules],
                    }
                },
                "columnKind": "unicodeCodePoints",
                "results": results,
            }
        ],
    }
    return _clean_str(json.dumps(document, indent=2, ensure_ascii=False)) + "\n"


def _clean_str(text: str) -> str:
    return _SURROGATES_RE.sub("\ufffd", text)


_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_NAMED_ESCAPES = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _escape_text(value: str) -> str:
    return _CONTROL_RE.sub(
        lambda match: _NAMED_ESCAPES.get(match.group(), f"\\u{ord(match.group()):04x}"),
        value,
    )


def _format_finding(finding: Finding) -> str:
    base = (
        f"{_escape_text(finding.path)}:{finding.line}:{finding.column}: {_escape_text(finding.rule_id)}: "
        f"{_escape_text(finding.description)} [{_escape_text(finding.severity)}] match={redact(finding.secret)}"
    )
    if finding.commit:
        return f"{base} commit={_escape_text(finding.commit)}"
    return base


def _finding_json(finding: Finding) -> dict:
    return {
        "rule_id": finding.rule_id,
        "description": finding.description,
        "severity": finding.severity,
        "path": finding.path,
        "line": finding.line,
        "column": finding.column,
        "end_line": finding.end_line,
        "end_column": finding.end_column,
        "match": redact(finding.secret),
        "redacted": True,
        "commit": finding.commit,
    }


def _sarif_rule(rule: Rule) -> dict:
    return {
        "id": rule.id,
        "name": rule.id,
        "shortDescription": {"text": rule.description},
        "fullDescription": {"text": rule.description},
        "defaultConfiguration": {"level": _sarif_level(rule.severity)},
        "properties": {
            "severity": rule.severity,
            "tags": ["security", "secret"],
        },
    }


def _sarif_level(severity: str) -> str:
    lowered = severity.lower()
    if lowered in {"critical", "high", "error"}:
        return "error"
    if lowered in {"medium", "moderate", "warning"}:
        return "warning"
    return "note"


def _fingerprint(finding: Finding, redacted: str) -> str:
    raw = "\n".join(
        [
            finding.rule_id,
            finding.path,
            str(finding.line),
            str(finding.column),
            redacted,
            finding.commit or "",
        ]
    )
    return hashlib.sha256(_clean_str(raw).encode("utf-8")).hexdigest()
