from __future__ import annotations

import os
import re
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path

from leakwright.errors import LeakwrightError

_HASH_RE = re.compile(r"[0-9a-fA-F]{7,64}")
_HUNK_RE = re.compile(r"\+(\d+)(?:,(\d+))?")
_C_ESCAPES = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13}
# Fixed prefixes, so a user's diff.noprefix setting cannot change the paths.
_PREFIXES = ["--src-prefix=a/", "--dst-prefix=b/"]


@dataclass(frozen=True)
class AddedChunk:
    path: str
    start_line: int
    text: str
    commit: str | None = None


def git_root(path: Path) -> Path:
    _ensure_git()
    proc = _run_bytes(["git", "-C", str(path), "rev-parse", "--show-toplevel"])
    raw = proc.stdout.removesuffix(b"\n")
    if proc.returncode != 0 or not raw:
        raise LeakwrightError(f"not a git repository: {path}")
    return Path(os.fsdecode(raw))


def hooks_directory(repo: Path) -> Path:
    _ensure_git()
    proc = _run_bytes(["git", "rev-parse", "--git-path", "hooks"], cwd=repo)
    raw_bytes = proc.stdout.removesuffix(b"\n")
    if proc.returncode != 0 or not raw_bytes:
        raise LeakwrightError(f"not a git repository: {repo}")
    raw = Path(os.fsdecode(raw_bytes))
    if not raw.is_absolute():
        raw = (repo.resolve() / raw).resolve()
    return raw


def staged_diff(repo: Path) -> str:
    _ensure_git()
    proc = _run(_diff_command(), cwd=repo)
    if proc.returncode != 0:
        message = proc.stderr.strip() or proc.stdout.strip()
        if _empty_history(message):
            return ""
        raise LeakwrightError(message or "git diff --cached failed")
    return proc.stdout


def iter_history_diffs(repo: Path):
    """Yield (commit, diff) pairs. Merges give the lines that no parent has (--cc)."""
    commit: str | None = None
    diff_lines: list[str] = []
    for line in _history_lines(repo):
        stripped = line.rstrip("\r\n")
        if stripped.startswith("COMMIT ") and _HASH_RE.fullmatch(stripped[7:].strip()):
            if commit is not None:
                yield commit, "".join(diff_lines)
            commit = stripped[7:].strip()
            diff_lines = []
            continue
        if commit is not None:
            diff_lines.append(line)
    if commit is not None:
        yield commit, "".join(diff_lines)


def iter_commit_messages(repo: Path):
    _ensure_git()
    proc = _run(
        ["git", "--no-pager", "-c", "log.showSignature=false", "log", "--all", "--reverse", "--no-color", "--format=%H%x00%B%x00"],
        cwd=repo,
    )
    if proc.returncode != 0:
        if _empty_history(proc.stderr):
            return
        raise LeakwrightError(proc.stderr.strip() or "git log failed")
    fields = proc.stdout.split("\0")
    for commit, message in zip(fields[0::2], fields[1::2]):
        yield commit.strip(), message


def _history_lines(repo: Path):
    _ensure_git()
    cmd = [
        "git",
        "--no-pager",
        "-c",
        "core.quotepath=false",
        "-c",
        "log.showSignature=false",
        "log",
        "-p",
        "--cc",
        "--all",
        "--reverse",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "-U0",
        *_PREFIXES,
        "--pretty=tformat:COMMIT %H",
    ]
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=str(repo),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=_git_env(),
        )
    except OSError as exc:
        raise LeakwrightError(f"cannot run git: {exc.strerror or exc}") from exc
    stderr_parts: list[bytes] = []

    def _drain() -> None:
        if proc.stderr is not None:
            stderr_parts.append(proc.stderr.read())

    thread = threading.Thread(target=_drain)
    thread.start()
    try:
        assert proc.stdout is not None
        # Bytes, not text mode: a lone carriage return must not start a new line.
        for raw in proc.stdout:
            yield raw.decode("utf-8", errors="replace")
    finally:
        if proc.stdout is not None:
            proc.stdout.close()
        returncode = proc.wait()
        thread.join()
        if proc.stderr is not None:
            proc.stderr.close()
    if returncode != 0:
        message = b"".join(stderr_parts).decode("utf-8", errors="replace").strip()
        if _empty_history(message):
            return
        raise LeakwrightError(message or f"git log -p failed with exit {returncode}")


def added_chunks(diff_text: str, commit: str | None = None) -> list[AddedChunk]:
    chunks: list[AddedChunk] = []
    current_path: str | None = None
    new_line: int | None = None
    binary = False
    parents = 1
    buffer: list[tuple[int, str]] = []

    def flush() -> None:
        nonlocal buffer
        if not buffer or current_path is None:
            buffer = []
            return
        text = "\n".join(item[1] for item in buffer)
        chunks.append(
            AddedChunk(
                path=current_path,
                start_line=buffer[0][0],
                text=text,
                commit=commit,
            )
        )
        buffer = []

    for raw in diff_text.split("\n"):
        if raw.startswith(("diff --git ", "diff --cc ", "diff --combined ")):
            flush()
            current_path = None
            new_line = None
            binary = False
            parents = 1
            continue
        if raw.startswith("GIT binary patch") or raw.startswith("Binary files "):
            flush()
            binary = True
            continue
        if binary:
            continue
        if new_line is None and (raw.startswith("+++ ") or raw.startswith("--- ")):
            flush()
            if raw.startswith("+++ "):
                current_path = _parse_git_path(raw[4:])
            continue
        if raw.startswith("@@"):
            flush()
            # A merge hunk has one more @ and one more marker column per extra parent.
            parents = len(raw) - len(raw.lstrip("@")) - 1
            match = _HUNK_RE.search(raw)
            new_line = int(match.group(1)) if match else None
            continue
        if current_path is None or new_line is None:
            continue
        markers = raw[:parents]
        if markers == "+" * parents:
            buffer.append((new_line, raw[parents:]))
            new_line += 1
            continue
        if "-" in markers or raw.startswith("\\"):
            flush()
            continue
        flush()
        new_line += 1
    flush()
    return chunks


def _parse_git_path(spec: str) -> str | None:
    if "\t" in spec:
        # Git appends a tab after paths with spaces, including quoted ones; their own tabs are escaped.
        spec = spec.split("\t", 1)[0]
    if len(spec) >= 2 and spec[0] == '"' and spec[-1] == '"':
        spec = _git_unquote(spec)
    if spec == "/dev/null":
        return None
    if spec.startswith("a/") or spec.startswith("b/"):
        spec = spec[2:]
    if os.name == "nt":
        spec = spec.replace("\\", "/")
    return spec


def _git_unquote(spec: str) -> str:
    body = spec[1:-1]
    out = bytearray()
    index = 0
    while index < len(body):
        char = body[index]
        if char != "\\" or index + 1 >= len(body):
            out.extend(char.encode("utf-8"))
            index += 1
            continue
        nxt = body[index + 1]
        if nxt in _C_ESCAPES:
            out.append(_C_ESCAPES[nxt])
            index += 2
        elif nxt == "\\":
            out.append(92)
            index += 2
        elif nxt == '"':
            out.append(34)
            index += 2
        elif nxt in "01234567":
            end = index + 1
            while end < len(body) and end < index + 4 and body[end] in "01234567":
                end += 1
            out.append(int(body[index + 1 : end], 8) & 0xFF)
            index = end
        else:
            out.extend(nxt.encode("utf-8"))
            index += 2
    return out.decode("utf-8", errors="replace")


def _diff_command() -> list[str]:
    return [
        "git",
        "--no-pager",
        "-c",
        "core.quotepath=false",
        "diff",
        "--cached",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "-U0",
        "-p",
        *_PREFIXES,
    ]


def _git_env() -> dict[str, str]:
    # In a partial clone git would otherwise download missing objects.
    env = {**os.environ, "GIT_NO_LAZY_FETCH": "1", "LC_ALL": "C"}
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR"):
        env.pop(name, None)
    return env


def _run(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    proc = _run_bytes(cmd, cwd=cwd)
    return subprocess.CompletedProcess(
        proc.args,
        proc.returncode,
        proc.stdout.decode("utf-8", errors="replace"),
        proc.stderr.decode("utf-8", errors="replace"),
    )


def _run_bytes(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(
            cmd,
            cwd=str(cwd) if cwd is not None else None,
            capture_output=True,
            env=_git_env(),
            check=False,
        )
    except OSError as exc:
        raise LeakwrightError(f"cannot run git: {exc.strerror or exc}") from exc


def _ensure_git() -> None:
    try:
        proc = _run_bytes(["git", "--version"])
    except LeakwrightError as exc:
        raise LeakwrightError("git is not installed or not on PATH") from exc
    if proc.returncode != 0:
        raise LeakwrightError("git is not installed or not on PATH")


def _empty_history(message: str) -> bool:
    lowered = message.lower()
    return (
        "does not have any commits yet" in lowered
        or "ambiguous argument 'head'" in lowered
        or "bad revision 'head'" in lowered
    )
