from __future__ import annotations

import re
from pathlib import Path

from leakwright.errors import LeakwrightError
from leakwright.gitutil import hooks_directory

MARKER = "# leakwright-hook"
_SHELL_RE = re.compile(r"\b(?:sh|bash|dash|ash|ksh|zsh)\b")

HOOK_BLOCK = """\
# leakwright-hook
# Installed by leakwright. Remove this block to uninstall.
if command -v leakwright >/dev/null 2>&1; then
  leakwright scan --staged
  leakwright_status=$?
elif command -v python3 >/dev/null 2>&1; then
  python3 -m leakwright scan --staged
  leakwright_status=$?
elif command -v python >/dev/null 2>&1; then
  python -m leakwright scan --staged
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
    if hook.exists() and hook.is_dir():
        raise LeakwrightError(f"pre-commit hook path is a directory: {hook}")
    if hook.is_file() and not force:
        existing = hook.read_text(encoding="utf-8", errors="replace")
        if MARKER in existing:
            return "unchanged", hook
        first, _, rest = existing.partition("\n")
        if not first.startswith("#!"):
            first, rest = "#!/bin/sh", existing
        elif not _SHELL_RE.search(first):
            raise LeakwrightError(
                f"the existing pre-commit hook is not a shell script: {hook}\n"
                "Nothing was changed. Run 'leakwright scan --staged' from that hook yourself, "
                "or use --force to replace it."
            )
        # First, not last: an existing hook may exit or exec before its end.
        hook.write_text(f"{first}\n{HOOK_BLOCK}{rest}", encoding="utf-8", newline="\n")
        _make_executable(hook)
        return "updated", hook
    hook.write_text(HOOK_FILE, encoding="utf-8", newline="\n")
    _make_executable(hook)
    return "installed", hook


def _make_executable(path: Path) -> None:
    mode = path.stat().st_mode
    path.chmod(mode | 0o755)
