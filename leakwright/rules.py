from __future__ import annotations

import json
import math
import re
from dataclasses import replace
from pathlib import Path

from leakwright.errors import LeakwrightError
from leakwright.models import Rule


def default_rules_path() -> Path:
    return Path(__file__).resolve().parent / "data" / "rules.json"


def load_default_rules() -> list[Rule]:
    return load_rules(default_rules_path())


def load_rules(path: Path) -> list[Rule]:
    try:
        raw = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError) as exc:
        raise LeakwrightError(f"cannot read rules file: {path}: {exc}") from exc
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise LeakwrightError(f"invalid rules JSON: {path}: {exc}") from exc
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict) and isinstance(data.get("rules"), list):
        items = data["rules"]
    else:
        raise LeakwrightError(f"rules file must contain a rules array: {path}")
    rules: list[Rule] = []
    seen: set[str] = set()
    for index, item in enumerate(items):
        rule = _parse_rule(item, index, path)
        if rule.id in seen:
            raise LeakwrightError(f"duplicate rule id: {rule.id}")
        seen.add(rule.id)
        rules.append(rule)
    return rules


def configure_rules(
    rules: list[Rule],
    *,
    entropy_threshold: float | None = None,
    disable_entropy: bool = False,
) -> list[Rule]:
    threshold: float | None = None
    if entropy_threshold is not None:
        try:
            threshold = float(entropy_threshold)
        except (OverflowError, TypeError, ValueError) as exc:
            raise LeakwrightError("entropy threshold must be a non-negative number") from exc
        if isinstance(entropy_threshold, bool) or not math.isfinite(threshold) or threshold < 0:
            raise LeakwrightError("entropy threshold must be a non-negative number")
    prepared: list[Rule] = []
    for rule in rules:
        if rule.entropy is not None and disable_entropy:
            continue
        if rule.entropy is not None and threshold is not None:
            rule = replace(rule, entropy=threshold)
        prepared.append(rule)
    return prepared


def _parse_rule(item: object, index: int, path: Path) -> Rule:
    where = f"{path} rule {index + 1}"
    if not isinstance(item, dict):
        raise LeakwrightError(f"{where}: expected an object")
    rule_id = item.get("id")
    description = item.get("description")
    pattern = item.get("regex")
    if not isinstance(rule_id, str) or not rule_id.strip():
        raise LeakwrightError(f"{where}: missing id")
    if not isinstance(description, str) or not description.strip():
        raise LeakwrightError(f"{where}: missing description")
    if not isinstance(pattern, str) or not pattern:
        raise LeakwrightError(f"{where}: missing regex")
    severity = item.get("severity", "medium")
    if not isinstance(severity, str) or not severity.strip():
        raise LeakwrightError(f"{rule_id}: invalid severity")
    entropy = item.get("entropy", None)
    if entropy is not None:
        if isinstance(entropy, bool) or not isinstance(entropy, (int, float)):
            raise LeakwrightError(f"{rule_id}: entropy must be a number")
        try:
            entropy = float(entropy)
        except (OverflowError, ValueError) as exc:
            raise LeakwrightError(f"{rule_id}: entropy must be a finite non-negative number") from exc
        if not math.isfinite(entropy) or entropy < 0:
            raise LeakwrightError(f"{rule_id}: entropy must be a finite non-negative number")
    secret_group = item.get("secret_group", 0)
    if isinstance(secret_group, bool) or not isinstance(secret_group, int) or secret_group < 0:
        raise LeakwrightError(f"{rule_id}: secret_group must be a non-negative integer")
    keywords_raw = item.get("keywords", [])
    if not isinstance(keywords_raw, list) or not all(isinstance(word, str) for word in keywords_raw):
        raise LeakwrightError(f"{rule_id}: keywords must be a list of strings")
    exclude_raw = item.get("exclude_paths", [])
    if not isinstance(exclude_raw, list) or not all(isinstance(glob, str) for glob in exclude_raw):
        raise LeakwrightError(f"{rule_id}: exclude_paths must be a list of strings")
    flags = {}
    for name in ("mixed", "skip_placeholders"):
        flags[name] = item.get(name, False)
        if not isinstance(flags[name], bool):
            raise LeakwrightError(f"{rule_id}: {name} must be true or false")
    try:
        compiled = re.compile(pattern, re.MULTILINE)
    except (re.error, OverflowError, RecursionError) as exc:
        raise LeakwrightError(f"{rule_id}: invalid regex: {exc}") from exc
    if secret_group > compiled.groups:
        raise LeakwrightError(
            f"{rule_id}: secret_group {secret_group} exceeds capture group count {compiled.groups}"
        )
    return Rule(
        id=rule_id.strip(),
        description=description.strip(),
        pattern=pattern,
        regex=compiled,
        severity=severity.strip().lower(),
        entropy=entropy,
        secret_group=secret_group,
        keywords=tuple(keywords_raw),
        exclude_paths=tuple(exclude_raw),
        **flags,
    )
