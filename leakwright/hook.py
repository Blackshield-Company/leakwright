from __future__ import annotations

import os
import re
import stat
import tempfile
from pathlib import Path

from leakwright.errors import LeakwrightError
from leakwright.gitutil import hooks_directory

MARKER = "# leakwright-hook"
END_MARKER = "# end leakwright-hook"
_SHELL_RE = re.compile(r"\b(?:sh|bash|dash|ash|ksh|zsh)\b")
_MODULE_RUN = (
    'import os,sys;cwd=os.path.realpath(os.getcwd());'
    'sys.path[:]=[p for p in sys.path if p and os.path.realpath(p)!=cwd];'
    'from leakwright.cli import main;sys.exit(main(["scan","--staged"]))'
)

HOOK_BLOCK = f"""\
# leakwright-hook
# Installed by leakwright. Remove this block to uninstall.
if command -v leakwright >/dev/null 2>&1; then
  leakwright scan --staged
  leakwright_status=$?
elif command -v python3 >/dev/null 2>&1; then
  python3 -c '{_MODULE_RUN}'
  leakwright_status=$?
elif command -v python >/dev/null 2>&1; then
  python -c '{_MODULE_RUN}'
  leakwright_status=$?
else
  echo "leakwright: command not found" >&2
  exit 2
fi
if [ "$leakwright_status" -ne 0 ]; then
  exit "$leakwright_status"
fi
# end leakwright-hook
"""

HOOK_FILE = "#!/bin/sh\n" + HOOK_BLOCK + "exit 0\n"


def install_hook(repo: Path, *, force: bool = False) -> tuple[str, Path]:
    if not repo.exists() or not repo.is_dir():
        raise LeakwrightError(f"path does not exist: {repo}")
    try:
        hooks = hooks_directory(repo)
        hooks.mkdir(parents=True, exist_ok=True)
        hook = hooks / "pre-commit"
        return _install(hook, force=force)
    except OSError as exc:
        raise LeakwrightError(f"cannot install pre-commit hook in {repo}: {exc.strerror or exc}") from exc


def _install(hook: Path, *, force: bool) -> tuple[str, Path]:
    if hook.is_symlink():
        if not force:
            raise LeakwrightError(
                f"pre-commit hook is a symlink: {hook}\n"
                "Nothing was changed. Use --force to replace the symlink itself."
            )
    elif hook.exists() and hook.is_dir():
        raise LeakwrightError(f"pre-commit hook path is a directory: {hook}")
    elif hook.exists() and not hook.is_file():
        raise LeakwrightError(f"pre-commit hook path is not a regular file: {hook}")
    if hook.is_file() and not force:
        existing = hook.read_bytes()
        lines = {line.strip() for line in existing.splitlines()}
        if MARKER.encode() in lines and END_MARKER.encode() in lines:
            if hook.stat().st_mode & 0o111:
                return "unchanged", hook
            _make_executable(hook)
            return "updated", hook
        first, _, rest = existing.partition(b"\n")
        first = first.removesuffix(b"\r")
        if not first.startswith(b"#!"):
            first, rest = b"#!/bin/sh", existing
        elif not _SHELL_RE.search(first.decode("ascii", errors="ignore")):
            raise LeakwrightError(
                f"the existing pre-commit hook is not a shell script: {hook}\n"
                "Nothing was changed. Run 'leakwright scan --staged' from that hook yourself, "
                "or use --force to replace it."
            )
        mode = stat.S_IMODE(hook.stat().st_mode)
        data = first + b"\n" + HOOK_BLOCK.encode("utf-8") + rest
        _write_hook(hook, data, mode)
        return "updated", hook
    mode = stat.S_IMODE(hook.stat().st_mode) if hook.exists() else 0o755
    _write_hook(hook, HOOK_FILE.encode("utf-8"), mode)
    return "installed", hook


def _write_hook(hook: Path, data: bytes, mode: int) -> None:
    temp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(dir=hook.parent, prefix=".pre-commit-", delete=False) as handle:
            temp_name = handle.name
            handle.write(data)
        os.chmod(temp_name, mode | 0o755)
        os.replace(temp_name, hook)
        temp_name = None
    finally:
        if temp_name is not None:
            try:
                os.unlink(temp_name)
            except OSError:
                pass


def _make_executable(path: Path) -> None:
    mode = path.stat().st_mode
    path.chmod(mode | 0o755)
