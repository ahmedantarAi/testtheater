"""Command-line entrypoint for testtheater with strict stdout/stderr separation."""

from __future__ import annotations

import argparse
import contextlib
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from testtheater import SCHEMA_VERSION, __version__
from testtheater.diff import DiffError, find_repo_root, get_changed_lines
from testtheater.models import Finding
from testtheater.reporters import (
    DEFAULT_AGENT_LIMIT,
    MAX_SARIF_RESULTS,
    ReporterError,
    parse_agent_fields,
    render_agent,
    render_json,
    render_sarif,
    render_text,
)
from testtheater.rules import ConfigError, load_config, scan_paths

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def _configure_utf8_stream(stream: TextIO) -> None:
    reconfigure = getattr(stream, "reconfigure", None)
    if callable(reconfigure):
        with contextlib.suppress(OSError, ValueError):
            reconfigure(encoding="utf-8", errors="replace")


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="testtheater",
        description=(
            "Zero-execution static detector for weak, brittle, and reward-hacked "
            "tests ('test theater') on git diffs."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_parser = subparsers.add_parser(
        "check",
        help="Scan Python test files (or a git diff) for weak or cheating tests.",
    )
    check_parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Target file or directory to scan (default: current directory).",
    )
    check_parser.add_argument(
        "--diff",
        dest="diff_spec",
        default=None,
        help="Scope findings to git diff range (e.g. origin/main...HEAD).",
    )
    check_parser.add_argument(
        "--format",
        dest="output_format",
        choices=("text", "json", "agent", "sarif"),
        default="text",
        help="Output format (default: text).",
    )
    check_parser.add_argument(
        "--jsonl",
        action="store_true",
        help="Emit newline-delimited JSONL records (valid with --format json).",
    )
    check_parser.add_argument(
        "--strict",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Exit 1 on Tier-2 advisory warnings (use --no-strict to override pyproject.toml).",
    )
    check_parser.add_argument(
        "--ignore",
        action="append",
        default=[],
        help="Rule ID(s) to ignore (comma-separated or repeatable, e.g. --ignore TT101).",
    )
    check_parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Glob pattern(s) to exclude from scanning (repeatable).",
    )
    check_parser.add_argument(
        "--baseline",
        default=None,
        help="Path to a baseline JSON file of fingerprints to suppress.",
    )
    check_parser.add_argument(
        "--fields",
        default=None,
        help="Comma-separated Finding fields for --format agent output.",
    )
    check_parser.add_argument(
        "--limit",
        type=int,
        default=DEFAULT_AGENT_LIMIT,
        help=(
            f"Maximum findings returned in --format agent output (default: {DEFAULT_AGENT_LIMIT})."
        ),
    )
    check_parser.add_argument(
        "--cursor",
        type=int,
        default=0,
        help="Zero-based offset cursor for --format agent pagination (default: 0).",
    )
    check_parser.add_argument(
        "--output",
        default=None,
        help="Write machine output to a UTF-8 file instead of stdout.",
    )

    baseline_parser = subparsers.add_parser(
        "baseline",
        help="Generate a baseline JSON file of existing finding fingerprints.",
    )
    baseline_parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Target file or directory to scan (default: current directory).",
    )
    baseline_parser.add_argument(
        "--output",
        default=".testtheater-baseline.json",
        help="Baseline output path, or '-' for stdout (default: .testtheater-baseline.json).",
    )
    return parser


def _load_baseline(path: Path) -> frozenset[str]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Failed to read baseline file {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"Baseline file {path} must contain a JSON object.")
    fps = raw.get("fingerprints")
    if not isinstance(fps, list) or not all(isinstance(item, str) for item in fps):
        raise ConfigError(f"Baseline file {path} must contain a 'fingerprints' list of strings.")
    return frozenset(fps)


def _write_output(text: str, output_path: str | None, stdout: TextIO) -> None:
    if output_path is None or output_path == "-":
        stdout.write(text)
        return
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(text, encoding="utf-8")


def _resolve_root(target_path: Path, repo_root: Path | None) -> Path:
    if repo_root is not None:
        return repo_root
    return target_path.resolve() if target_path.is_dir() else target_path.resolve().parent


def _filter_baseline(findings: Sequence[Finding], baseline_fps: frozenset[str]) -> list[Finding]:
    if not baseline_fps:
        return list(findings)
    return [f for f in findings if f.fingerprint not in baseline_fps]


def _run_check(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    if args.jsonl and args.output_format != "json":
        stderr.write("error: --jsonl can only be used with --format json.\n")
        return EXIT_ERROR

    target = Path(args.path)
    if not target.exists():
        stderr.write(f"error: target path does not exist: {args.path}\n")
        return EXIT_ERROR

    repo_root = find_repo_root(target)
    root_dir = _resolve_root(target, repo_root)

    try:
        config = load_config(target, stop_root=repo_root)
    except ConfigError as exc:
        stderr.write(f"error: {exc}\n")
        return EXIT_ERROR

    diff_changes: dict[str, set[int]] | None = None
    if args.diff_spec is not None:
        if repo_root is None:
            stderr.write("error: --diff requires running inside a git repository.\n")
            return EXIT_ERROR
        try:
            diff_changes = get_changed_lines(repo_root, args.diff_spec, stderr=stderr)
        except DiffError as exc:
            stderr.write(f"error: {exc}\n")
            return EXIT_ERROR

    baseline_path_str = args.baseline if args.baseline is not None else config.baseline
    baseline_fps: frozenset[str] = frozenset()
    if baseline_path_str:
        baseline_path = Path(baseline_path_str)
        if not baseline_path.is_absolute() and args.baseline is None and config.config_root:
            baseline_path = config.config_root / baseline_path
        try:
            baseline_fps = _load_baseline(baseline_path)
        except ConfigError as exc:
            stderr.write(f"error: {exc}\n")
            return EXIT_ERROR

    cli_ignores: list[str] = []
    for raw_ignore in args.ignore:
        cli_ignores.extend(part.strip() for part in raw_ignore.split(",") if part.strip())

    scan_result = scan_paths(
        target,
        root_dir,
        config,
        diff_changes=diff_changes,
        ignore_rules=cli_ignores,
        extra_excludes=args.exclude,
    )
    for warning in scan_result.warnings:
        stderr.write(warning + "\n")

    findings = _filter_baseline(scan_result.findings, baseline_fps)

    try:
        if args.output_format == "text":
            rendered = render_text(findings)
        elif args.output_format == "json":
            rendered = render_json(findings, jsonl=args.jsonl)
        elif args.output_format == "agent":
            selected_fields = parse_agent_fields(args.fields)
            rendered = render_agent(
                findings,
                fields=selected_fields,
                limit=args.limit,
                cursor=args.cursor,
            )
        elif args.output_format == "sarif":
            if len(findings) > MAX_SARIF_RESULTS:
                stderr.write(
                    f"warning: SARIF output capped at {MAX_SARIF_RESULTS} results "
                    f"(total findings: {len(findings)}; "
                    f"{len(findings) - MAX_SARIF_RESULTS} omitted).\n"
                )
            rendered = render_sarif(findings)
        else:
            stderr.write(f"error: unsupported format: {args.output_format}\n")
            return EXIT_ERROR
        _write_output(rendered, args.output, stdout)
    except (ReporterError, OSError) as exc:
        stderr.write(f"error: {exc}\n")
        return EXIT_ERROR

    effective_strict = config.strict if args.strict is None else bool(args.strict)
    has_hard_fail = any(f.tier == "hard-fail" for f in findings)
    has_advisory = any(f.tier == "advisory" for f in findings)
    if has_hard_fail or (effective_strict and has_advisory):
        return EXIT_FINDINGS
    return EXIT_OK


def _run_baseline(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    target = Path(args.path)
    if not target.exists():
        stderr.write(f"error: target path does not exist: {args.path}\n")
        return EXIT_ERROR

    repo_root = find_repo_root(target)
    root_dir = _resolve_root(target, repo_root)

    try:
        config = load_config(target, stop_root=repo_root)
    except ConfigError as exc:
        stderr.write(f"error: {exc}\n")
        return EXIT_ERROR

    scan_result = scan_paths(target, root_dir, config)
    for warning in scan_result.warnings:
        stderr.write(warning + "\n")

    fingerprints = sorted({f.fingerprint for f in scan_result.findings if f.fingerprint})
    payload = {
        "schema_version": SCHEMA_VERSION,
        "tool": "testtheater",
        "version": __version__,
        "count": len(fingerprints),
        "fingerprints": fingerprints,
    }
    rendered = json.dumps(payload, indent=2, ensure_ascii=True) + "\n"
    try:
        _write_output(rendered, args.output, stdout)
    except OSError as exc:
        stderr.write(f"error: {exc}\n")
        return EXIT_ERROR
    if args.output != "-":
        stderr.write(f"Wrote baseline with {len(fingerprints)} fingerprint(s) to {args.output}\n")
    return EXIT_OK


def main(
    argv: Sequence[str] | None = None,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """CLI entrypoint returning semantic exit code (0=ok, 1=findings, 2=error)."""
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    if stdout is None:
        _configure_utf8_stream(out)
    if stderr is None:
        _configure_utf8_stream(err)

    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else EXIT_ERROR

    if args.command == "check":
        return _run_check(args, out, err)
    if args.command == "baseline":
        return _run_baseline(args, out, err)
    err.write(f"error: unknown command: {args.command}\n")
    return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
