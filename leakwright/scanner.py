from __future__ import annotations

import bisect
import errno
import os
import re
import stat
from pathlib import Path

from leakwright.allowlist import Allowlist, glob_match
from leakwright.errors import LeakwrightError
from leakwright.gitutil import added_chunks, git_root, iter_commit_messages, iter_history_diffs, staged_diff
from leakwright.models import Finding, Rule, ScanResult
from leakwright.values import is_mixed, is_placeholder, is_random_enough, is_url_placeholder

DEFAULT_MAX_BYTES = 10_485_760
COMMIT_MESSAGE_PATH = "COMMIT_MESSAGE"
_SURROGATES_RE = re.compile(r"[\ud800-\udfff]")
MAX_FINDINGS_PER_FILE = 5000
SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".bzr",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".eggs",
    "site-packages",
}
BINARY_SUFFIXES = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".pdf",
    ".zip",
    ".gz",
    ".tgz",
    ".bz2",
    ".7z",
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".mp3",
    ".mp4",
    ".avi",
    ".mov",
    ".class",
    ".jar",
    ".pyc",
    ".pyo",
    ".o",
    ".a",
    ".wasm",
    ".tar",
}


def scan_target(
    path: Path,
    rules: list[Rule],
    allow: Allowlist,
    *,
    staged: bool = False,
    history: bool = False,
    max_bytes: int = DEFAULT_MAX_BYTES,
    verbose: bool = False,
) -> ScanResult:
    if staged and history:
        raise LeakwrightError("--staged and --history are mutually exclusive")
    if not path.exists():
        raise LeakwrightError(f"path does not exist: {path}")
    if staged or history:
        if not path.is_dir():
            raise LeakwrightError("--staged and --history require a directory")
        repo = git_root(path)
        if staged:
            return scan_staged(repo, rules, allow)
        return scan_history(repo, rules, allow)
    if path.is_file():
        parent = path.parent.resolve()
        return _scan_files(
            [parent / path.name], parent, rules, allow, max_bytes=max_bytes, verbose=verbose, follow_symlinks=True
        )
    if path.is_dir():
        return scan_directory(path, rules, allow, max_bytes=max_bytes, verbose=verbose)
    raise LeakwrightError(f"path does not exist: {path}")


def scan_directory(
    root: Path,
    rules: list[Rule],
    allow: Allowlist,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    verbose: bool = False,
) -> ScanResult:
    root = root.resolve()
    files: list[Path] = []
    walk_errors: list[str] = []

    def _on_walk_error(exc: OSError) -> None:
        rel = _relative(Path(exc.filename), root) if exc.filename else root.name
        walk_errors.append(f"unreadable: {rel}: {exc.strerror or exc}")

    for dirpath, dirnames, filenames in os.walk(root, onerror=_on_walk_error, followlinks=False):
        dirnames[:] = sorted(
            name for name in dirnames if name not in SKIP_DIRS
        )
        base = Path(dirpath)
        for name in sorted(filenames):
            candidate = base / name
            if not candidate.is_symlink():
                files.append(candidate)
    result = _scan_files(files, root, rules, allow, max_bytes=max_bytes, verbose=verbose)
    result.errors.extend(walk_errors)
    return result


def scan_staged(repo: Path, rules: list[Rule], allow: Allowlist) -> ScanResult:
    repo = git_root(repo)
    return _scan_chunks(added_chunks(staged_diff(repo)), rules, allow)


def scan_history(repo: Path, rules: list[Rule], allow: Allowlist) -> ScanResult:
    repo = git_root(repo)
    result = ScanResult()
    for commit, diff_text in iter_history_diffs(repo):
        partial = _scan_chunks(added_chunks(diff_text, commit=commit), rules, allow)
        result.findings.extend(partial.findings)
        result.errors.extend(partial.errors)
        result.files_scanned += partial.files_scanned
    for commit, message in iter_commit_messages(repo):
        result.findings.extend(
            scan_text(message, rules, path=COMMIT_MESSAGE_PATH, allow=allow, commit=commit)
        )
    result.findings = _dedupe_sort(result.findings)
    result.errors = list(dict.fromkeys(result.errors))
    return result


def scan_text(
    text: str,
    rules: list[Rule],
    *,
    path: str = "sample.txt",
    allow: Allowlist | None = None,
    commit: str | None = None,
    line_offset: int = 0,
) -> list[Finding]:
    findings, _ = _scan_text(
        text,
        rules,
        path=path,
        allow=allow,
        commit=commit,
        line_offset=line_offset,
        normalize_lines=True,
        max_findings=MAX_FINDINGS_PER_FILE,
    )
    return findings


def _scan_text(
    text: str,
    rules: list[Rule],
    *,
    path: str,
    allow: Allowlist | None = None,
    commit: str | None = None,
    line_offset: int = 0,
    normalize_lines: bool = True,
    max_findings: int,
) -> tuple[list[Finding], bool]:
    allow = allow or Allowlist()
    if allow.ignores_path(path):
        return [], False
    text = _normalize(text) if normalize_lines else text
    lowered = text.lower()
    line_index = text.split("\n")
    starts = _line_starts(text)
    active = [
        rule
        for rule in rules
        if not allow.ignores_rule(rule.id, path)
        and not any(glob_match(path, pattern) for pattern in rule.exclude_paths)
    ]
    specific = [rule for rule in active if rule.entropy is None]
    generic = [rule for rule in active if rule.entropy is not None]
    findings: list[Finding] = []
    spans: list[tuple[int, int]] = []
    for rule in specific:
        if _collect(
            rule, text, lowered, line_index, starts, path, allow, commit, line_offset,
            findings, spans, gated=False, max_findings=max_findings,
        ):
            return findings, True
    for rule in generic:
        if _collect(
            rule, text, lowered, line_index, starts, path, allow, commit, line_offset,
            findings, spans, gated=True, max_findings=max_findings,
        ):
            return findings, True
    return findings, False


def _scan_files(
    files: list[Path],
    root: Path,
    rules: list[Rule],
    allow: Allowlist,
    *,
    max_bytes: int,
    verbose: bool,
    follow_symlinks: bool = False,
) -> ScanResult:
    result = ScanResult()
    root = root.resolve()
    nofollow = getattr(os, "O_NOFOLLOW", 0) if not follow_symlinks else 0
    for file_path in files:
        rel = _relative(file_path, root)
        if allow.ignores_path(rel):
            if verbose:
                result.skipped.append(f"allowlist: {rel}")
            continue
        if file_path.suffix.lower() in BINARY_SUFFIXES:
            if verbose:
                result.skipped.append(f"binary: {rel}")
            continue
        if not follow_symlinks and not nofollow and file_path.is_symlink():
            continue
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | nofollow
        try:
            fd = os.open(file_path, flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP and not follow_symlinks:
                continue
            result.errors.append(f"unreadable: {rel}: {exc.strerror or exc}")
            continue
        try:
            handle = os.fdopen(fd, "rb")
        except OSError as exc:
            os.close(fd)
            result.errors.append(f"unreadable: {rel}: {exc.strerror or exc}")
            continue
        with handle:
            try:
                info = os.fstat(handle.fileno())
                if not stat.S_ISREG(info.st_mode):
                    continue
                if info.st_size > max_bytes:
                    result.warnings.append(f"not scanned, larger than {max_bytes} bytes: {rel}")
                    continue
                chunks: list[bytes] = []
                remaining = max_bytes + 1
                while remaining > 0:
                    chunk = handle.read(min(remaining, 1024 * 1024))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    remaining -= len(chunk)
                data = b"".join(chunks)
            except OSError as exc:
                result.errors.append(f"unreadable: {rel}: {exc.strerror or exc}")
                continue
        if len(data) > max_bytes:
            result.warnings.append(f"not scanned, larger than {max_bytes} bytes: {rel}")
            continue
        text = _decode_utf16(data)
        if text is None and b"\x00" in data[:8192]:
            if verbose:
                result.skipped.append(f"binary: {rel}")
            continue
        if text is None:
            text = data.decode("utf-8", errors="replace")
        result.files_scanned += 1
        file_findings, truncated = _scan_text(
            text, rules, path=rel, allow=allow, max_findings=MAX_FINDINGS_PER_FILE
        )
        result.findings.extend(file_findings)
        if truncated:
            result.errors.append(f"truncated findings while scanning {rel}")
    result.findings = _dedupe_sort(result.findings)
    return result


def _scan_chunks(chunks: list, rules: list[Rule], allow: Allowlist) -> ScanResult:
    result = ScanResult()
    per_file: dict[tuple[str, str | None], list[Finding]] = {}
    truncated: set[tuple[str, str | None]] = set()
    for chunk in chunks:
        if allow.ignores_path(chunk.path):
            continue
        key = (chunk.path, chunk.commit)
        if key not in per_file:
            per_file[key] = []
            result.files_scanned += 1
        current = per_file[key]
        file_findings, was_truncated = _scan_text(
            chunk.text,
            rules,
            path=chunk.path,
            allow=allow,
            commit=chunk.commit,
            line_offset=max(chunk.start_line - 1, 0),
            normalize_lines=False,
            max_findings=max(0, MAX_FINDINGS_PER_FILE - len(current)),
        )
        current.extend(file_findings)
        if was_truncated:
            truncated.add(key)
    for items in per_file.values():
        result.findings.extend(items)
    reported_paths: set[str] = set()
    for key in per_file:
        if key in truncated and key[0] not in reported_paths:
            reported_paths.add(key[0])
            result.errors.append(f"truncated findings while scanning {key[0]}")
    result.findings = _dedupe_sort(result.findings)
    return result


def _collect(
    rule: Rule,
    text: str,
    lowered: str,
    line_index: list[str],
    starts: list[int],
    path: str,
    allow: Allowlist,
    commit: str | None,
    line_offset: int,
    findings: list[Finding],
    spans: list[tuple[int, int]],
    *,
    gated: bool,
    max_findings: int,
) -> bool:
    if rule.keywords and not any(word.lower() in lowered for word in rule.keywords):
        return False
    regex = rule.regex
    assert hasattr(regex, "finditer")
    for match in regex.finditer(text):
        start, end = _span(match, rule.secret_group)
        if start < 0 or end <= start:
            continue
        if gated and any(start < existing_end and existing_start < end for existing_start, existing_end in spans):
            continue
        secret = text[start:end]
        line, column = _offset_to_pos(starts, start)
        end_line, end_column = _offset_to_pos(starts, end)
        last_line = end_line - 1 if end_column == 1 and end > start else end_line
        last_line = max(line, last_line)
        spanned = line_index[line - 1 : last_line] if line_index else []
        if allow.inline_allows(spanned, rule.id) or allow.ignores_secret(secret, spanned):
            continue
        if rule.skip_placeholders and is_url_placeholder(secret):
            continue
        if gated and rule.entropy is not None:
            if is_placeholder(secret) or (rule.mixed and not is_mixed(secret)):
                continue
            if not is_random_enough(secret, rule.entropy):
                continue
        if len(findings) >= max_findings:
            return True
        findings.append(
            Finding(
                rule_id=rule.id,
                description=rule.description,
                severity=rule.severity,
                path=path,
                line=line + line_offset,
                column=column,
                end_line=end_line + line_offset,
                end_column=end_column,
                secret=secret,
                commit=commit,
            )
        )
        spans.append((start, end))
    return False


def _span(match: object, group: int) -> tuple[int, int]:
    if group <= 0:
        return match.span(0)  # type: ignore[attr-defined]
    try:
        start, end = match.span(group)  # type: ignore[attr-defined]
    except IndexError:
        return -1, -1
    if start < 0 or end < 0:
        # The chosen group did not take part: use the first group that did.
        for index in range(1, match.re.groups + 1):  # type: ignore[attr-defined]
            if match.start(index) >= 0:  # type: ignore[attr-defined]
                return match.span(index)  # type: ignore[attr-defined]
        return -1, -1
    return start, end


def _decode_utf16(data: bytes) -> str | None:
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return data.decode("utf-32", errors="replace")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    return None


def _normalize(text: str) -> str:
    if text.startswith("\ufeff"):
        text = text[1:]
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _line_starts(text: str) -> list[int]:
    starts = [0]
    index = text.find("\n")
    while index >= 0:
        starts.append(index + 1)
        index = text.find("\n", index + 1)
    return starts


def _offset_to_pos(starts: list[int], offset: int) -> tuple[int, int]:
    line = bisect.bisect_right(starts, offset)
    if line < 1:
        line = 1
    start = starts[line - 1]
    return line, offset - start + 1


def _relative(path: Path, root: Path) -> str:
    try:
        text = Path(os.path.relpath(path, root)).as_posix()
    except ValueError:
        text = path.name
    text = _SURROGATES_RE.sub("\ufffd", text)
    return text if text != "." else _SURROGATES_RE.sub("\ufffd", path.name)


def _dedupe_sort(findings: list[Finding]) -> list[Finding]:
    unique: dict[tuple, Finding] = {}
    for finding in findings:
        unique.setdefault(finding.identity(), finding)
    return sorted(unique.values(), key=lambda item: item.identity())
