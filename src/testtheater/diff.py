"""Git diff scoping, shallow-clone detection, and changed-line-to-test mapping."""

from __future__ import annotations

import ast
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_UNQUOTE_ESCAPES = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "\\": "\\",
    '"': '"',
}

TestNode = ast.FunctionDef | ast.AsyncFunctionDef


class DiffError(RuntimeError):
    """Raised when git diff execution or argument validation fails."""


@dataclass(frozen=True, slots=True)
class TestSpan:
    """Line span and AST reference for a pytest or unittest test function/method."""

    name: str
    start_line: int
    end_line: int
    decorator_start_line: int
    node: TestNode


def _unquote_git_path(raw: str) -> str:
    if not (len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"'):
        return raw
    inner = raw[1:-1]
    out: list[str] = []
    idx = 0
    while idx < len(inner):
        ch = inner[idx]
        if ch == "\\" and idx + 1 < len(inner):
            nxt = inner[idx + 1]
            if nxt in _UNQUOTE_ESCAPES:
                out.append(_UNQUOTE_ESCAPES[nxt])
                idx += 2
                continue
            if idx + 3 < len(inner) and all(c in "01234567" for c in inner[idx + 1 : idx + 4]):
                oct_bytes = bytearray()
                while (
                    idx + 3 < len(inner)
                    and inner[idx] == "\\"
                    and all(c in "01234567" for c in inner[idx + 1 : idx + 4])
                ):
                    oct_bytes.append(int(inner[idx + 1 : idx + 4], 8))
                    idx += 4
                out.append(oct_bytes.decode("utf-8", errors="replace"))
                continue
        out.append(ch)
        idx += 1
    return "".join(out)


def validate_diff_spec(diff_spec: str) -> str:
    """Validate and normalize a git revision range specification."""
    spec = diff_spec.strip()
    if not spec:
        raise DiffError("Diff specification must not be empty.")
    if any(ch in spec for ch in ("\x00", "\n", "\r")):
        raise DiffError("Diff specification contains illegal control characters.")
    if spec.startswith("-"):
        raise DiffError(f"Diff specification must not start with '-': {spec!r}")
    if ".." in spec:
        return spec
    return f"{spec}...HEAD"


def find_repo_root(start_path: Path) -> Path | None:
    """Return the enclosing git repository root, or ``None`` if outside a git repo."""
    target = start_path if start_path.is_dir() else start_path.parent
    try:
        proc = subprocess.run(
            ["git", "-C", str(target), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            shell=False,
        )
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    root_str = proc.stdout.strip()
    return Path(root_str).resolve() if root_str else None


def is_shallow_repository(repo_root: Path) -> bool:
    """Return ``True`` if ``repo_root`` is a shallow git clone (e.g. ``fetch-depth: 1``)."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--is-shallow-repository"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            shell=False,
        )
    except OSError:
        return False
    return proc.returncode == 0 and proc.stdout.strip().lower() == "true"


def _extract_plus_path(raw: str) -> str:
    """Extract path from a unified diff ``+++ `` header, handling quotes and trailing tab."""
    if raw.startswith('"'):
        idx = 1
        while idx < len(raw):
            ch = raw[idx]
            if ch == "\\" and idx + 1 < len(raw):
                idx += 2
                continue
            if ch == '"':
                return _unquote_git_path(raw[: idx + 1])
            idx += 1
        return _unquote_git_path(raw)
    return raw.split("\t", 1)[0]


def parse_unified_diff(diff_text: str) -> dict[str, set[int]]:
    """Parse ``git diff --unified=0`` output into ``{posix_path: {added_line_numbers}}``."""
    changed: dict[str, set[int]] = {}
    current_path: str | None = None

    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            current_path = None
            continue
        if line.startswith("+++ "):
            raw_target = _extract_plus_path(line[4:])
            if raw_target == "/dev/null" or not raw_target:
                current_path = None
            elif raw_target.startswith("b/"):
                current_path = raw_target[2:].replace("\\", "/")
            else:
                current_path = raw_target.replace("\\", "/")
            continue
        if current_path is None:
            continue
        match = _HUNK_HEADER_RE.match(line)
        if not match:
            continue
        new_start = int(match.group(1))
        new_count = int(match.group(2)) if match.group(2) is not None else 1
        if new_start < 1 or new_count <= 0:
            continue
        changed.setdefault(current_path, set()).update(range(new_start, new_start + new_count))

    return changed


def get_changed_lines(
    repo_root: Path,
    diff_spec: str,
    stderr: TextIO = sys.stderr,
) -> dict[str, set[int]]:
    """Run ``git diff --unified=0 --diff-filter=AMR -M <rev>`` and return added lines."""
    rev = validate_diff_spec(diff_spec)
    shallow = is_shallow_repository(repo_root)
    if shallow:
        stderr.write(
            "warning: shallow git repository detected (fetch-depth: 1); "
            "diff scoping may be incomplete or fail. Use `fetch-depth: 0` in CI.\n"
        )

    cmd = [
        "git",
        "-c",
        "core.quotepath=false",
        "-C",
        str(repo_root),
        "diff",
        "--unified=0",
        "--diff-filter=AMR",
        "-M",
        rev,
        "--",
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            shell=False,
        )
    except OSError as exc:
        raise DiffError(f"Failed to execute git: {exc}") from exc

    if proc.returncode != 0:
        detail = proc.stderr.strip() or f"git exited with code {proc.returncode}"
        hint = " (shallow clone detected; re-fetch with `fetch-depth: 0`)" if shallow else ""
        raise DiffError(f"git diff failed for {rev!r}: {detail}{hint}")

    return parse_unified_diff(proc.stdout)


def _is_test_class(node: ast.ClassDef) -> bool:
    if node.name.startswith("Test"):
        return True
    for base in node.bases:
        if isinstance(base, ast.Name) and base.id in ("TestCase", "IsolatedAsyncioTestCase"):
            return True
        if isinstance(base, ast.Attribute) and base.attr in (
            "TestCase",
            "IsolatedAsyncioTestCase",
        ):
            return True
    return False


def _make_test_span(node: TestNode, qualname: str) -> TestSpan:
    decorator_start = min((d.lineno for d in node.decorator_list), default=node.lineno)
    end_line = node.end_lineno if node.end_lineno is not None else node.lineno
    return TestSpan(
        name=qualname,
        start_line=node.lineno,
        end_line=end_line,
        decorator_start_line=decorator_start,
        node=node,
    )


def _collect_class_test_spans(cls: ast.ClassDef, prefix: str, spans: list[TestSpan]) -> None:
    qual_prefix = f"{prefix}.{cls.name}" if prefix else cls.name
    for member in cls.body:
        if isinstance(
            member, (ast.FunctionDef, ast.AsyncFunctionDef)
        ) and member.name.startswith("test_"):
            spans.append(_make_test_span(member, f"{qual_prefix}.{member.name}"))
        elif isinstance(member, ast.ClassDef) and _is_test_class(member):
            _collect_class_test_spans(member, qual_prefix, spans)


def collect_test_spans(tree: ast.Module) -> list[TestSpan]:
    """Collect top-level ``test_*`` functions and methods on (possibly nested) test classes."""
    spans: list[TestSpan] = []
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if stmt.name.startswith("test_"):
                spans.append(_make_test_span(stmt, stmt.name))
        elif isinstance(stmt, ast.ClassDef) and _is_test_class(stmt):
            _collect_class_test_spans(stmt, "", spans)
    return spans


def map_lines_to_tests(tree: ast.Module, changed_lines: set[int]) -> list[TestSpan]:
    """Return test functions whose decorator or body range overlaps ``changed_lines``."""
    if not changed_lines:
        return []
    matched: list[TestSpan] = []
    for span in collect_test_spans(tree):
        if any(span.decorator_start_line <= line <= span.end_line for line in changed_lines):
            matched.append(span)
    return matched
