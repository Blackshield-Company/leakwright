from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from leakwright.errors import LeakwrightError

INLINE_RE = re.compile(
    r"(?:^|[ \t;])(?:#|//)[ \t]*leakwright:allow(?![A-Za-z0-9_-])(?:"
    r"[ \t]+([A-Za-z0-9][A-Za-z0-9_.-]*(?:[ \t]*,[ \t]*[A-Za-z0-9][A-Za-z0-9_.-]*)*)(?![A-Za-z0-9_/.-])"
    r"|(?![ \t]+(?:[,@A-Za-z0-9_/]|-[A-Za-z0-9]))"
    r")"
)


def glob_match(path: str, pattern: str) -> bool:
    path = _strip_prefix(path.replace("\\", "/"))
    pattern = _strip_prefix(pattern.replace("\\", "/"))
    if not pattern:
        return False
    if pattern.endswith("/"):
        pattern += "**"
    if "/" not in pattern:
        pattern = "**/" + pattern
    return _glob_regex(pattern).fullmatch(path) is not None


def _strip_prefix(value: str) -> str:
    while True:
        if value.startswith("./"):
            value = value[2:]
        elif value.startswith("/"):
            value = value[1:]
        else:
            return value


@lru_cache(maxsize=512)
def _glob_regex(pattern: str) -> re.Pattern[str]:
    parts: list[str] = ["^"]
    index = 0
    last_double_star_slash = False
    while index < len(pattern):
        if pattern.startswith("**/", index):
            if not last_double_star_slash:
                parts.append("(?:[^/]+/)*")
            last_double_star_slash = True
            index += 3
        elif pattern.startswith("**", index):
            parts.append(".*")
            last_double_star_slash = False
            index += 2
        elif pattern[index] == "*":
            parts.append("[^/]*")
            last_double_star_slash = False
            index += 1
        elif pattern[index] == "?":
            parts.append("[^/]")
            last_double_star_slash = False
            index += 1
        else:
            parts.append(re.escape(pattern[index]))
            last_double_star_slash = False
            index += 1
    parts.append("$")
    return re.compile("".join(parts))


@dataclass
class Allowlist:
    paths: tuple[str, ...] = ()
    regexes: tuple[re.Pattern[str], ...] = ()
    disabled_rules: frozenset[str] = field(default_factory=frozenset)
    rule_paths: tuple[tuple[str, str], ...] = ()

    def ignores_path(self, rel: str) -> bool:
        return any(glob_match(rel, pattern) for pattern in self.paths)

    def ignores_rule(self, rule_id: str, rel: str) -> bool:
        if rule_id in self.disabled_rules:
            return True
        return any(
            rule_id == blocked and glob_match(rel, pattern)
            for blocked, pattern in self.rule_paths
        )

    def ignores_secret(self, secret: str, lines: list[str]) -> bool:
        for regex in self.regexes:
            if regex.search(secret):
                return True
            if any(regex.search(line) for line in lines):
                return True
        return False

    def inline_allows(self, lines: list[str], rule_id: str) -> bool:
        for line in lines:
            match = INLINE_RE.search(line)
            if not match:
                continue
            spec = match.group(1)
            if not spec:
                return True
            allowed = {part.strip() for part in spec.split(",") if part.strip()}
            if rule_id in allowed:
                return True
        return False


def parse_allowlist(text: str, *, origin: str = ".leakwrightignore") -> Allowlist:
    paths: list[str] = []
    regexes: list[re.Pattern[str]] = []
    disabled: set[str] = set()
    rule_paths: list[tuple[str, str]] = []
    if text.startswith("\ufeff"):
        text = text[1:]
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("rule:"):
            rest = line[5:].strip()
            if not rest:
                raise LeakwrightError(f"{origin}:{number}: empty rule")
            if rest.startswith("path:"):
                raise LeakwrightError(f"{origin}:{number}: rule path requires a rule id and a glob")
            scoped = re.match(r"^(.*?)\s+path:(.*)$", rest)
            if scoped:
                rule_id = scoped.group(1).strip()
                pattern = scoped.group(2).strip()
                if not rule_id or not pattern:
                    raise LeakwrightError(f"{origin}:{number}: rule path requires a rule id and a glob")
                rule_paths.append((rule_id, pattern))
            else:
                disabled.add(rest)
            continue
        if line.startswith("path:"):
            pattern = line[5:].strip()
            if not pattern:
                raise LeakwrightError(f"{origin}:{number}: empty path pattern")
            paths.append(pattern)
            continue
        if line.startswith("regex:"):
            pattern = line[6:].strip()
            if not pattern:
                raise LeakwrightError(f"{origin}:{number}: empty regex")
            try:
                regexes.append(re.compile(pattern))
            except (re.error, OverflowError, RecursionError) as exc:
                raise LeakwrightError(f"{origin}:{number}: invalid regex: {exc}") from exc
            continue
        paths.append(line)
    return Allowlist(
        paths=tuple(paths),
        regexes=tuple(regexes),
        disabled_rules=frozenset(disabled),
        rule_paths=tuple(rule_paths),
    )


def load_allowlist(path: Path) -> Allowlist:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise LeakwrightError(f"cannot read allowlist: {path}: {exc}") from exc
    return parse_allowlist(text, origin=str(path))


def discover_allowlist(root: Path) -> Allowlist:
    candidate = root / ".leakwrightignore"
    if candidate.is_file():
        return load_allowlist(candidate)
    return Allowlist()
