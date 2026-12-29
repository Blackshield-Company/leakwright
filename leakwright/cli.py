from __future__ import annotations

import argparse
import math
import sys
from pathlib import Path

from leakwright import __version__
from leakwright.allowlist import Allowlist, discover_allowlist, load_allowlist
from leakwright.errors import LeakwrightError
from leakwright.gitutil import git_root
from leakwright.hook import install_hook
from leakwright.report import render, summary_line
from leakwright.rules import configure_rules, default_rules_path, load_rules
from leakwright.scanner import DEFAULT_MAX_BYTES, scan_target


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 1
    except BrokenPipeError:
        try:
            sys.stdout.close()
        except Exception:
            pass
        return 0
    except (LeakwrightError, OSError) as exc:
        print(f"leakwright: {exc}", file=sys.stderr)
        return 2


def _main(argv: list[str] | None) -> int:
    _configure_stdio()
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help(sys.stderr)
        return 2
    if args.command == "version":
        print(f"leakwright {__version__}")
        return 0
    if args.command == "install-hook":
        action, hook = install_hook(Path(args.path), force=args.force)
        if action == "unchanged":
            print(f"pre-commit hook already contains leakwright: {hook}")
        elif action == "updated":
            print(f"updated pre-commit hook: {hook}")
        else:
            print(f"installed pre-commit hook: {hook}")
        return 0
    return _scan(args)


def _scan(args: argparse.Namespace) -> int:
    if args.staged and args.history:
        raise LeakwrightError("--staged and --history are mutually exclusive")
    if args.entropy_threshold is not None and (
        not math.isfinite(args.entropy_threshold) or args.entropy_threshold < 0
    ):
        raise LeakwrightError("entropy threshold must be a non-negative number")
    if args.max_bytes < 1:
        raise LeakwrightError("max-bytes must be a positive integer")
    path = Path(args.path)
    if not path.exists():
        raise LeakwrightError(f"path does not exist: {path}")
    rules_path = Path(args.rules) if args.rules else default_rules_path()
    if not rules_path.is_file():
        raise LeakwrightError(f"rules file not found: {rules_path}")
    rules = configure_rules(
        load_rules(rules_path),
        entropy_threshold=args.entropy_threshold,
        disable_entropy=args.no_entropy,
    )
    allow_root = path if path.is_dir() else path.parent
    if args.staged or args.history:
        if not path.is_dir():
            raise LeakwrightError("--staged and --history require a directory")
        allow_root = git_root(path)
    allow = _allowlist(args.allowlist, allow_root)
    result = scan_target(
        path,
        rules,
        allow,
        staged=args.staged,
        history=args.history,
        max_bytes=args.max_bytes,
        verbose=args.verbose,
    )
    for error in result.errors:
        print(f"leakwright: {error}", file=sys.stderr)
    for warning in result.warnings:
        print(f"leakwright: warning: {warning}", file=sys.stderr)
    if args.verbose:
        for skipped in result.skipped:
            print(f"leakwright: skip {skipped}", file=sys.stderr)
        print(f"leakwright: scanned {result.files_scanned} file(s)", file=sys.stderr)
    report = render(result.findings, args.format, rules)
    if args.output:
        destination = Path(args.output)
        if destination.parent and str(destination.parent) not in {"", "."} and not destination.parent.exists():
            raise LeakwrightError(f"output directory does not exist: {destination.parent}")
        try:
            destination.write_text(report, encoding="utf-8", newline="\n")
        except OSError as exc:
            raise LeakwrightError(f"cannot write report: {destination}: {exc.strerror or exc}") from exc
    if not args.quiet and not args.output:
        sys.stdout.write(report)
    if args.format != "text" or args.output:
        if not args.quiet:
            print(summary_line(len(result.findings)), file=sys.stderr)
            if args.output:
                print(f"leakwright: wrote report to {args.output}", file=sys.stderr)
    if result.findings:
        return 1
    if result.errors:
        return 2
    return 0


def _allowlist(explicit: str | None, root: Path) -> Allowlist:
    if explicit:
        path = Path(explicit)
        if not path.is_file():
            raise LeakwrightError(f"allowlist not found: {path}")
        return load_allowlist(path)
    return discover_allowlist(root)


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            return


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="leakwright",
        description="Scan a directory, staged changes, or git history for leaked secrets.",
    )
    parser.add_argument("--version", action="version", version=f"leakwright {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="scan a directory, the index, or git history")
    scan.add_argument("path", nargs="?", default=".", help="file or directory to scan (default: .)")
    scan.add_argument("--staged", action="store_true", help="scan staged changes (git diff --cached)")
    scan.add_argument("--history", action="store_true", help="scan full git history (git log -p --all)")
    scan.add_argument(
        "--format",
        "-f",
        type=str.lower,
        choices=("text", "json", "sarif"),
        default="text",
        help="report format (default: text)",
    )
    scan.add_argument("--rules", help="JSON rules file (default: built-in rules)")
    scan.add_argument("--allowlist", help="allowlist file (default: .leakwrightignore if present)")
    scan.add_argument(
        "--entropy-threshold",
        type=float,
        help="override the Shannon entropy threshold on generic rules",
    )
    scan.add_argument("--no-entropy", action="store_true", help="disable generic high-entropy rules")
    scan.add_argument(
        "--max-bytes",
        type=int,
        default=DEFAULT_MAX_BYTES,
        help=f"skip files larger than this many bytes (default: {DEFAULT_MAX_BYTES})",
    )
    scan.add_argument("-o", "--output", help="write the report to this file instead of stdout")
    scan.add_argument("--quiet", action="store_true", help="suppress the report; exit status is unchanged")
    scan.add_argument("--verbose", action="store_true", help="print skip notices and a file count to stderr")

    hook = sub.add_parser("install-hook", help="install a git pre-commit hook that scans staged changes")
    hook.add_argument("path", nargs="?", default=".", help="repository path (default: .)")
    hook.add_argument("--force", action="store_true", help="replace an existing pre-commit hook")

    sub.add_parser("version", help="print the version")
    return parser
