"""Static AST analysis engine, config loader, and inline suppression parser."""

from __future__ import annotations

import ast
import io
import os
import re
import tokenize
import tomllib
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from testtheater.diff import TestNode, TestSpan, collect_test_spans, map_lines_to_tests
from testtheater.models import (
    RULES,
    Finding,
    build_line_fingerprints,
    sort_findings,
    to_posix_relative,
)
from testtheater.sanitize import sanitize_snippet, sanitize_text

_SUPPRESSION_FULL_RE = re.compile(
    r"#\s*testtheater:\s*ignore\[([A-Za-z0-9_,\s]+)\]\s*--\s*(.+?)\s*$"
)
_SUPPRESSION_ANY_RE = re.compile(r"#\s*testtheater:\s*ignore(?:\[([^\]]*)\])?(.*)$")
_ALLOWED_CONFIG_KEYS = frozenset({"include", "exclude", "strict", "ignore", "baseline"})
_MAX_FOLD_DEPTH = 200

_SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        "dist",
        "build",
    }
)

_MOCK_CONSTRUCTOR_NAMES = frozenset(
    {
        "Mock",
        "MagicMock",
        "AsyncMock",
        "NonCallableMock",
        "NonCallableMagicMock",
        "PropertyMock",
        "create_autospec",
    }
)
_PATCH_ATTR_NAMES = frozenset({"patch", "object", "dict", "multiple"})
_MOCK_ASSERT_PREFIXES = ("assert_called", "assert_awaited")
_MOCK_ASSERT_EXACT = frozenset(
    {"assert_not_called", "assert_any_call", "assert_has_calls", "assert_not_awaited"}
)
_WEAK_MOCK_ASSERTS = frozenset({"assert_called", "assert_called_once", "assert_awaited"})
_LOGGING_ROOTS = frozenset({"log", "logger", "logging"})
_PYTEST_RAISES_NAMES = frozenset({"raises", "warns", "deprecated_call"})
_UNITTEST_FAIL_NAMES = frozenset({"fail"})
_BUILTIN_NON_SUT = frozenset(
    {
        "len",
        "str",
        "repr",
        "bool",
        "int",
        "float",
        "list",
        "tuple",
        "set",
        "dict",
        "frozenset",
        "isinstance",
        "issubclass",
        "type",
        "id",
        "hash",
        "print",
        "enumerate",
        "zip",
        "range",
        "sorted",
        "reversed",
        "any",
        "all",
    }
)


class ConfigError(ValueError):
    """Raised when ``[tool.testtheater]`` in ``pyproject.toml`` is invalid."""


@dataclass(frozen=True, slots=True)
class TestTheaterConfig:
    """Configuration loaded from ``pyproject.toml`` ``[tool.testtheater]``."""

    include: tuple[str, ...] | None = None
    exclude: tuple[str, ...] = ()
    strict: bool = False
    ignore: frozenset[str] = field(default_factory=frozenset)
    baseline: str | None = None
    config_root: Path | None = None


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Result of scanning one or more Python test files."""

    findings: list[Finding]
    warnings: list[str]
    files_scanned: int


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    norm = pattern.replace("\\", "/")
    parts: list[str] = ["^"]
    idx = 0
    length = len(norm)
    while idx < length:
        if norm[idx : idx + 3] == "**/":
            parts.append("(?:.*/)?")
            idx += 3
        elif norm[idx : idx + 2] == "**":
            parts.append(".*")
            idx += 2
        elif norm[idx] == "*":
            parts.append("[^/]*")
            idx += 1
        elif norm[idx] == "?":
            parts.append("[^/]")
            idx += 1
        else:
            parts.append(re.escape(norm[idx]))
            idx += 1
    parts.append("$")
    return re.compile("".join(parts))


def _matches_any_glob(rel_posix: str, patterns: Sequence[str]) -> bool:
    return any(_glob_to_regex(pat).match(rel_posix) for pat in patterns)


def _is_default_test_file(rel_posix: str) -> bool:
    name = rel_posix.rsplit("/", 1)[-1]
    if not name.endswith(".py"):
        return False
    if name.startswith("test_") or name.endswith("_test.py"):
        return True
    segments = rel_posix.split("/")[:-1]
    return "tests" in segments and name != "conftest.py"


def _as_str_tuple(raw: object, key: str) -> tuple[str, ...]:
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise ConfigError(f"[tool.testtheater].{key} must be a list of strings.")
    return tuple(raw)


def load_config(start_path: Path, stop_root: Path | None = None) -> TestTheaterConfig:
    """Load ``[tool.testtheater]`` from the nearest ``pyproject.toml`` upward."""
    current = start_path.resolve()
    if current.is_file():
        current = current.parent
    boundary = stop_root.resolve() if stop_root is not None else None

    pyproject_path: Path | None = None
    while True:
        candidate = current / "pyproject.toml"
        if candidate.is_file():
            pyproject_path = candidate
            break
        if boundary is not None and current == boundary:
            break
        if current.parent == current:
            break
        current = current.parent

    if pyproject_path is None:
        return TestTheaterConfig()

    try:
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"Failed to parse {pyproject_path}: {exc}") from exc

    tool_section = data.get("tool", {})
    if not isinstance(tool_section, dict):
        raise ConfigError("[tool] in pyproject.toml must be a table.")
    section = tool_section.get("testtheater")
    if section is None:
        return TestTheaterConfig(config_root=pyproject_path.parent)
    if not isinstance(section, dict):
        raise ConfigError("[tool.testtheater] must be a table.")

    unknown_keys = sorted(set(section.keys()) - _ALLOWED_CONFIG_KEYS)
    if unknown_keys:
        allowed = ", ".join(sorted(_ALLOWED_CONFIG_KEYS))
        raise ConfigError(
            f"Unknown key(s) in [tool.testtheater]: {', '.join(unknown_keys)}. "
            f"Allowed keys: {allowed}."
        )

    include = _as_str_tuple(section["include"], "include") if "include" in section else None
    exclude = _as_str_tuple(section["exclude"], "exclude") if "exclude" in section else ()

    strict_raw = section.get("strict", False)
    if not isinstance(strict_raw, bool):
        raise ConfigError("[tool.testtheater].strict must be a boolean.")

    ignore = (
        frozenset(_as_str_tuple(section["ignore"], "ignore"))
        if "ignore" in section
        else frozenset()
    )

    baseline_raw = section.get("baseline")
    if baseline_raw is None or baseline_raw == "":
        baseline: str | None = None
    elif isinstance(baseline_raw, str):
        baseline = baseline_raw
    else:
        raise ConfigError("[tool.testtheater].baseline must be a string.")

    return TestTheaterConfig(
        include=include,
        exclude=exclude,
        strict=strict_raw,
        ignore=ignore,
        baseline=baseline,
        config_root=pyproject_path.parent,
    )


def _extract_comment_tokens(source: str) -> list[tuple[int, str]]:
    comments: list[tuple[int, str]] = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(source).readline):
            if tok.type == tokenize.COMMENT:
                comments.append((tok.start[0], tok.string))
    except (tokenize.TokenError, IndentationError, UnicodeEncodeError):
        for lineno, line in enumerate(source.splitlines(), start=1):
            hash_pos = line.find("#")
            if hash_pos != -1:
                comments.append((lineno, line[hash_pos:]))
    return comments


def parse_suppressions(
    source: str,
    file_path: str,
) -> tuple[dict[int, set[str]], list[str]]:
    """Parse ``# testtheater: ignore[TTxxx] -- <reason>`` inline suppressions."""
    suppressions: dict[int, set[str]] = {}
    warnings: list[str] = []

    for lineno, comment in _extract_comment_tokens(source):
        full_match = _SUPPRESSION_FULL_RE.search(comment)
        if full_match:
            rule_ids = {
                rid.strip().upper() for rid in full_match.group(1).split(",") if rid.strip()
            }
            reason = sanitize_text(full_match.group(2)).strip()
            if rule_ids and reason:
                valid_ids = {rid for rid in rule_ids if rid in RULES}
                unknown_ids = sorted(rule_ids - valid_ids)
                if unknown_ids:
                    warnings.append(
                        f"warning: {file_path}:{lineno}: ignoring unknown rule ID(s) in "
                        f"suppression comment: {', '.join(unknown_ids)}"
                    )
                if valid_ids:
                    suppressions.setdefault(lineno, set()).update(valid_ids)
                continue
        if _SUPPRESSION_ANY_RE.search(comment):
            warnings.append(
                f"warning: {file_path}:{lineno}: ignoring invalid suppression comment "
                "(requires `# testtheater: ignore[TTxxx] -- <reason>`)"
            )

    return suppressions, warnings


def _is_suppressed(
    suppressions: dict[int, set[str]],
    rule_id: str,
    start_line: int,
    test_def_line: int,
    end_line: int | None = None,
) -> bool:
    span_end = end_line if end_line is not None and end_line >= start_line else start_line
    candidate_lines = set(range(start_line, span_end + 1))
    candidate_lines.update((start_line - 1, test_def_line, test_def_line - 1))
    return any(rule_id in suppressions.get(line, ()) for line in candidate_lines)


@dataclass(frozen=True, slots=True)
class _ImportAliases:
    pytest_names: set[str]
    mark_names: set[str]
    pytest_direct_funcs: set[str]
    unittest_names: set[str]
    unittest_skip_names: set[str]


def _collect_import_aliases(tree: ast.Module) -> _ImportAliases:
    """Return local names bound to pytest/unittest modules and skip/raises/fail helpers."""
    pytest_names: set[str] = {"pytest"}
    mark_names: set[str] = set()
    pytest_direct_funcs: set[str] = set()
    unittest_names: set[str] = {"unittest"}
    unittest_skip_names: set[str] = set()

    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name
                if alias.name == "pytest":
                    pytest_names.add(local)
                elif alias.name == "unittest":
                    unittest_names.add(local)
        elif isinstance(node, ast.ImportFrom):
            if node.module == "pytest":
                for alias in node.names:
                    local = alias.asname or alias.name
                    if alias.name == "mark":
                        mark_names.add(local)
                    elif alias.name in ("skip", "raises", "warns", "deprecated_call", "fail"):
                        pytest_direct_funcs.add(f"{local}:{alias.name}")
            elif node.module == "unittest":
                for alias in node.names:
                    local = alias.asname or alias.name
                    if alias.name == "skip":
                        unittest_skip_names.add(local)
    return _ImportAliases(
        pytest_names=pytest_names,
        mark_names=mark_names,
        pytest_direct_funcs=pytest_direct_funcs,
        unittest_names=unittest_names,
        unittest_skip_names=unittest_skip_names,
    )


def _is_unittest_skip_decorator(
    decorator: ast.expr,
    aliases: _ImportAliases,
) -> bool:
    call_node = decorator if isinstance(decorator, ast.Call) else None
    target = call_node.func if call_node is not None else decorator
    dotted = _dotted_name(target)
    if dotted is None:
        return False
    parts = dotted.split(".")
    if len(parts) == 2 and parts[0] in aliases.unittest_names and parts[1] == "skip":
        return True
    return len(parts) == 1 and parts[0] in aliases.unittest_skip_names


def _dotted_name(expr: ast.expr) -> str | None:
    parts: list[str] = []
    current: ast.expr = expr
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
        return ".".join(reversed(parts))
    return None


def _is_pytest_mark_decorator(
    decorator: ast.expr,
    mark_attr: str,
    pytest_names: set[str],
    mark_names: set[str],
) -> tuple[bool, ast.Call | None]:
    call_node = decorator if isinstance(decorator, ast.Call) else None
    target = call_node.func if call_node is not None else decorator
    dotted = _dotted_name(target)
    if dotted is None:
        return False, None
    parts = dotted.split(".")
    if (
        len(parts) == 3
        and parts[0] in pytest_names
        and parts[1] == "mark"
        and parts[2] == mark_attr
    ):
        return True, call_node
    if len(parts) == 2 and parts[0] in mark_names and parts[1] == mark_attr:
        return True, call_node
    return False, None


def _is_pytest_func_call(
    expr: ast.expr,
    func_name: str,
    pytest_names: set[str],
    pytest_direct_funcs: set[str],
) -> bool:
    if not isinstance(expr, ast.Call):
        return False
    dotted = _dotted_name(expr.func)
    if dotted is None:
        return False
    parts = dotted.split(".")
    if len(parts) == 2 and parts[0] in pytest_names and parts[1] == func_name:
        return True
    return len(parts) == 1 and f"{parts[0]}:{func_name}" in pytest_direct_funcs


def _is_mock_assert_call(expr: ast.expr) -> tuple[bool, str | None]:
    if not isinstance(expr, ast.Call) or not isinstance(expr.func, ast.Attribute):
        return False, None
    attr = expr.func.attr
    if attr in _MOCK_ASSERT_EXACT or attr.startswith(_MOCK_ASSERT_PREFIXES):
        return True, attr
    return False, None


def _is_unittest_assert_call(expr: ast.expr) -> bool:
    if not isinstance(expr, ast.Call) or not isinstance(expr.func, ast.Attribute):
        return False
    if isinstance(expr.func.value, ast.Name) and expr.func.value.id == "self":
        attr = expr.func.attr
        return attr.startswith("assert") or attr in _UNITTEST_FAIL_NAMES
    return False


def _is_pytest_raises_call(
    expr: ast.expr,
    pytest_names: set[str],
    pytest_direct_funcs: set[str],
) -> bool:
    return any(
        _is_pytest_func_call(expr, name, pytest_names, pytest_direct_funcs)
        for name in _PYTEST_RAISES_NAMES
    )


def _is_fail_call(
    expr: ast.expr,
    pytest_names: set[str],
    pytest_direct_funcs: set[str],
) -> bool:
    if _is_pytest_func_call(expr, "fail", pytest_names, pytest_direct_funcs):
        return True
    return (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and isinstance(expr.func.value, ast.Name)
        and expr.func.value.id == "self"
        and expr.func.attr == "fail"
    )


def _is_always_false_assert(stmt: ast.stmt) -> bool:
    if not isinstance(stmt, ast.Assert):
        return False
    return _fold_bool_expr(stmt.test) is False


def _is_raise_assertion_error(stmt: ast.stmt) -> bool:
    if not isinstance(stmt, ast.Raise) or stmt.exc is None:
        return False
    if isinstance(stmt.exc, ast.Name) and stmt.exc.id == "AssertionError":
        return True
    return (
        isinstance(stmt.exc, ast.Call)
        and isinstance(stmt.exc.func, ast.Name)
        and stmt.exc.func.id == "AssertionError"
    )


def _is_pure_expr(expr: ast.expr) -> bool:
    for node in ast.walk(expr):
        if isinstance(node, (ast.Call, ast.Yield, ast.YieldFrom, ast.Await, ast.NamedExpr)):
            return False
    return True


def _fold_bool_expr(expr: ast.expr, _depth: int = 0) -> bool | None:
    negate = False
    current = expr
    # Iteratively unwind nested `not` operators to avoid RecursionError on deep chains.
    while isinstance(current, ast.UnaryOp) and isinstance(current.op, ast.Not):
        negate = not negate
        current = current.operand

    if _depth >= _MAX_FOLD_DEPTH:
        return None

    result: bool | None = None
    if isinstance(current, ast.Constant):
        if isinstance(current.value, (bool, int, float, complex, str, bytes, type(None))):
            result = bool(current.value)
    elif isinstance(current, (ast.Tuple, ast.List, ast.Set)):
        result = len(current.elts) > 0
    elif isinstance(current, ast.Dict):
        result = len(current.keys) > 0
    elif (
        isinstance(current, ast.Call)
        and isinstance(current.func, ast.Name)
        and current.func.id == "bool"
        and not current.keywords
    ):
        if len(current.args) == 0:
            result = False
        elif len(current.args) == 1:
            result = _fold_bool_expr(current.args[0], _depth + 1)
    elif isinstance(current, ast.BoolOp):
        values = [_fold_bool_expr(v, _depth + 1) for v in current.values]
        if isinstance(current.op, ast.Or):
            if any(v is True for v in values):
                result = True
            elif all(v is False for v in values):
                result = False
        elif isinstance(current.op, ast.And):
            if any(v is False for v in values):
                result = False
            elif all(v is True for v in values):
                result = True

    if result is None:
        return None
    return (not result) if negate else result


def _is_tautological_unittest_call(call: ast.Call) -> tuple[bool, str | None]:
    if not isinstance(call.func, ast.Attribute):
        return False, None
    if not (isinstance(call.func.value, ast.Name) and call.func.value.id == "self"):
        return False, None
    attr = call.func.attr
    if attr in ("assertTrue", "assert_"):
        arg = call.args[0] if call.args else _extract_kwarg(call, "expr")
        if arg is not None and _is_tautological_assert(arg)[0]:
            return True, f"`self.{attr}(...)` assertion always evaluates to True"
    elif attr == "assertFalse":
        arg = call.args[0] if call.args else _extract_kwarg(call, "expr")
        if arg is not None and _fold_bool_expr(arg) is False:
            return True, "`self.assertFalse(...)` assertion always passes"
    elif attr in ("assertEqual", "assertEquals", "assertIs") and len(call.args) >= 2:
        left, right = call.args[0], call.args[1]
        if (
            _is_pure_expr(left)
            and _is_pure_expr(right)
            and ast.dump(left, include_attributes=False)
            == ast.dump(right, include_attributes=False)
        ):
            return True, f"`self.{attr}(x, x)` self-comparison always passes"
    return False, None


def _is_tautological_assert(test: ast.expr) -> tuple[bool, str | None]:
    if isinstance(test, ast.Tuple) and len(test.elts) > 0:
        return True, "truthy non-empty tuple assertion `assert (cond, 'msg')` always passes"
    folded = _fold_bool_expr(test)
    if folded is True:
        return True, "tautological assertion always evaluates to True"
    if (
        isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and len(test.comparators) == 1
        and isinstance(test.ops[0], (ast.Eq, ast.Is))
        and _is_pure_expr(test.left)
        and _is_pure_expr(test.comparators[0])
    ):
        left_dump = ast.dump(test.left, include_attributes=False)
        right_dump = ast.dump(test.comparators[0], include_attributes=False)
        if left_dump == right_dump:
            return True, "self-comparison assertion always evaluates to True"
    return False, None


def _is_is_not_none(test: ast.expr) -> bool:
    return (
        isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and len(test.comparators) == 1
        and isinstance(test.ops[0], ast.IsNot)
        and isinstance(test.comparators[0], ast.Constant)
        and test.comparators[0].value is None
    )


def _is_isinstance_call(test: ast.expr) -> bool:
    return (
        isinstance(test, ast.Call)
        and isinstance(test.func, ast.Name)
        and test.func.id == "isinstance"
    )


def _is_weak_assert_expr(test: ast.expr) -> bool:
    if _is_tautological_assert(test)[0]:
        return True
    if _is_is_not_none(test) or _is_isinstance_call(test):
        return True
    if isinstance(test, ast.Name):
        return True
    if (
        isinstance(test, ast.Call)
        and isinstance(test.func, ast.Name)
        and test.func.id == "bool"
    ):
        return True
    return (
        isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and len(test.comparators) == 1
        and isinstance(test.ops[0], ast.GtE)
        and isinstance(test.comparators[0], ast.Constant)
        and test.comparators[0].value == 0
        and isinstance(test.left, ast.Call)
        and isinstance(test.left.func, ast.Name)
        and test.left.func.id == "len"
    )


def _iter_direct_nodes(stmts: Sequence[ast.stmt]) -> Iterator[ast.AST]:
    """Yield AST nodes within ``stmts`` without descending into nested defs/classes."""
    stack: list[ast.AST] = list(reversed(stmts))
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        for child in reversed(list(ast.iter_child_nodes(node))):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            stack.append(child)


def _iter_direct_stmts(
    stmts: Sequence[ast.stmt],
    *,
    skip_finally: bool = False,
) -> Iterator[ast.stmt]:
    for stmt in stmts:
        yield stmt
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While)):
            yield from _iter_direct_stmts(stmt.body, skip_finally=skip_finally)
            yield from _iter_direct_stmts(stmt.orelse, skip_finally=skip_finally)
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            yield from _iter_direct_stmts(stmt.body, skip_finally=skip_finally)
        elif isinstance(stmt, (ast.Try, ast.TryStar)):
            yield from _iter_direct_stmts(stmt.body, skip_finally=skip_finally)
            for handler in stmt.handlers:
                yield from _iter_direct_stmts(handler.body, skip_finally=skip_finally)
            yield from _iter_direct_stmts(stmt.orelse, skip_finally=skip_finally)
            if not skip_finally:
                yield from _iter_direct_stmts(stmt.finalbody, skip_finally=skip_finally)
        elif isinstance(stmt, ast.Match):
            for case in stmt.cases:
                yield from _iter_direct_stmts(case.body, skip_finally=skip_finally)


def _is_empty_iterable(expr: ast.expr) -> bool:
    if isinstance(expr, (ast.List, ast.Tuple, ast.Set)) and len(expr.elts) == 0:
        return True
    if isinstance(expr, ast.Dict) and len(expr.keys) == 0:
        return True
    if isinstance(expr, ast.Constant) and isinstance(expr.value, (str, bytes)):
        return len(expr.value) == 0
    if isinstance(expr, ast.Call):
        if isinstance(expr.func, ast.Name) and expr.func.id in ("list", "tuple", "set", "dict"):
            return len(expr.args) == 0 and len(expr.keywords) == 0
        if (
            isinstance(expr.func, ast.Name)
            and expr.func.id == "range"
            and len(expr.args) == 1
            and isinstance(expr.args[0], ast.Constant)
            and expr.args[0].value == 0
        ):
            return True
    return False


def _is_swallowing_stmt(stmt: ast.stmt) -> bool:
    if isinstance(stmt, (ast.Pass, ast.Continue, ast.Return)):
        return True
    if isinstance(stmt, ast.Expr):
        val = stmt.value
        if isinstance(val, ast.Constant) and (val.value is Ellipsis or isinstance(val.value, str)):
            return True
        if isinstance(val, ast.Call):
            if isinstance(val.func, ast.Name) and val.func.id == "print":
                return True
            dotted = _dotted_name(val.func)
            if dotted is not None and dotted.split(".")[0] in _LOGGING_ROOTS:
                return True
    return False


def _stmt_list_has_assertion(
    stmts: Sequence[ast.stmt],
    pytest_names: set[str],
    pytest_direct_funcs: set[str],
) -> bool:
    for node in _iter_direct_nodes(stmts):
        if isinstance(node, ast.Assert):
            return True
        if isinstance(node, ast.Call) and (
            _is_pytest_raises_call(node, pytest_names, pytest_direct_funcs)
            or _is_fail_call(node, pytest_names, pytest_direct_funcs)
            or _is_mock_assert_call(node)[0]
            or _is_unittest_assert_call(node)
        ):
            return True
    return False


def _ends_with_fail(
    stmts: Sequence[ast.stmt],
    pytest_names: set[str],
    pytest_direct_funcs: set[str],
) -> bool:
    if not stmts:
        return False
    last = stmts[-1]
    if isinstance(last, ast.Expr) and _is_fail_call(last.value, pytest_names, pytest_direct_funcs):
        return True
    return _is_always_false_assert(last) or _is_raise_assertion_error(last)


def _is_guard_fail_if(
    stmt: ast.If,
    pytest_names: set[str],
    pytest_direct_funcs: set[str],
) -> bool:
    """Return True for guard checks such as ``if unmapped: pytest.fail(...)``."""
    return bool(not stmt.orelse and _ends_with_fail(stmt.body, pytest_names, pytest_direct_funcs))


def _is_assertion_error_handler(handler: ast.ExceptHandler) -> bool:
    """Return True iff the handler catches specifically ``AssertionError``."""
    if isinstance(handler.type, ast.Name):
        return handler.type.id == "AssertionError"
    return (
        isinstance(handler.type, ast.Attribute) and handler.type.attr == "AssertionError"
    )


def _is_deliberate_raise_try(stmts: Sequence[ast.stmt]) -> bool:
    """Return True when a ``try`` body consists solely of an explicit ``raise``."""
    return len(stmts) == 1 and isinstance(stmts[0], ast.Raise)


def _is_nonempty_branch(stmts: Sequence[ast.stmt]) -> bool:
    return not _is_empty_body(stmts)


def _has_raises_in_stmts(
    stmts: Sequence[ast.stmt],
    pytest_names: set[str],
    pytest_direct_funcs: set[str],
) -> bool:
    for node in _iter_direct_nodes(stmts):
        if isinstance(node, ast.Call) and _is_pytest_raises_call(
            node, pytest_names, pytest_direct_funcs
        ):
            return True
    return False


def _has_guaranteed_assertion(
    stmts: Sequence[ast.stmt],
    pytest_names: set[str],
    pytest_direct_funcs: set[str],
    *,
    is_parametrized: bool = False,
) -> bool:
    for stmt in stmts:
        if isinstance(stmt, ast.Assert):
            return True
        if _is_raise_assertion_error(stmt):
            return True
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            call = stmt.value
            if (
                _is_fail_call(call, pytest_names, pytest_direct_funcs)
                or _is_mock_assert_call(call)[0]
                or _is_unittest_assert_call(call)
                or _is_pytest_raises_call(call, pytest_names, pytest_direct_funcs)
            ):
                return True
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            if any(
                _is_pytest_raises_call(item.context_expr, pytest_names, pytest_direct_funcs)
                for item in stmt.items
            ):
                return True
            if _has_guaranteed_assertion(
                stmt.body, pytest_names, pytest_direct_funcs, is_parametrized=is_parametrized
            ):
                return True
        elif isinstance(stmt, ast.If):
            if _is_guard_fail_if(stmt, pytest_names, pytest_direct_funcs):
                return True
            if (
                stmt.orelse
                and _has_guaranteed_assertion(
                    stmt.body, pytest_names, pytest_direct_funcs, is_parametrized=is_parametrized
                )
                and _has_guaranteed_assertion(
                    stmt.orelse, pytest_names, pytest_direct_funcs, is_parametrized=is_parametrized
                )
            ):
                return True
            if is_parametrized and stmt.orelse:
                body_raises = _has_raises_in_stmts(stmt.body, pytest_names, pytest_direct_funcs)
                else_raises = _has_raises_in_stmts(stmt.orelse, pytest_names, pytest_direct_funcs)
                if (body_raises and _is_nonempty_branch(stmt.orelse)) or (
                    else_raises and _is_nonempty_branch(stmt.body)
                ):
                    return True
        elif isinstance(stmt, (ast.For, ast.AsyncFor)):
            if not _is_empty_iterable(stmt.iter) and _has_guaranteed_assertion(
                stmt.body, pytest_names, pytest_direct_funcs, is_parametrized=is_parametrized
            ):
                return True
        elif isinstance(stmt, (ast.Try, ast.TryStar)):
            if _has_guaranteed_assertion(
                stmt.body, pytest_names, pytest_direct_funcs, is_parametrized=is_parametrized
            ):
                return True
            if _has_guaranteed_assertion(
                stmt.orelse, pytest_names, pytest_direct_funcs, is_parametrized=is_parametrized
            ):
                return True
            if _has_guaranteed_assertion(
                stmt.finalbody, pytest_names, pytest_direct_funcs, is_parametrized=is_parametrized
            ):
                return True
        elif isinstance(stmt, ast.Match) and stmt.cases:
            has_wildcard = any(
                isinstance(c.pattern, ast.MatchAs) and c.pattern.pattern is None and c.guard is None
                for c in stmt.cases
            )
            if has_wildcard and all(
                _has_guaranteed_assertion(
                    c.body, pytest_names, pytest_direct_funcs, is_parametrized=is_parametrized
                )
                for c in stmt.cases
            ):
                return True
    return False


def _is_empty_body(stmts: Sequence[ast.stmt]) -> bool:
    if not stmts:
        return True
    for stmt in stmts:
        if isinstance(stmt, ast.Pass):
            continue
        if isinstance(stmt, ast.Return) and (
            stmt.value is None
            or (isinstance(stmt.value, ast.Constant) and stmt.value.value is None)
        ):
            continue
        if (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and (stmt.value.value is Ellipsis or isinstance(stmt.value.value, str))
        ):
            continue
        return False
    return True


def _is_mock_constructor_or_patch(expr: ast.expr) -> bool:
    if not isinstance(expr, ast.Call):
        return False
    dotted = _dotted_name(expr.func)
    if dotted is None:
        return False
    parts = dotted.split(".")
    last = parts[-1]
    if last in _MOCK_CONSTRUCTOR_NAMES:
        return True
    if last == "patch" or (len(parts) >= 2 and parts[-2] == "patch" and last in _PATCH_ATTR_NAMES):
        return True
    if len(parts) == 2 and parts[0] == "monkeypatch" and last == "setattr":
        return True
    return (
        len(parts) >= 2
        and parts[0] == "mocker"
        and last in (_MOCK_CONSTRUCTOR_NAMES | {"patch"})
    )


def _extract_kwarg(call: ast.Call, name: str) -> ast.expr | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _is_strict_true_xfail(call: ast.Call | None) -> bool:
    if call is None:
        return False
    val = _extract_kwarg(call, "strict")
    return isinstance(val, ast.Constant) and val.value is True


def _make_finding(
    rule_id: str,
    file_path: str,
    start_line: int,
    end_line: int,
    function_name: str,
    message: str,
    lines: Sequence[str],
    fingerprints: Sequence[str],
) -> Finding:
    spec = RULES[rule_id]
    safe_start = max(1, min(start_line, max(1, len(lines))))
    safe_end = max(safe_start, min(end_line, max(1, len(lines))))
    raw_snippet = lines[safe_start - 1] if lines else ""
    fp = fingerprints[safe_start - 1] if fingerprints else ""
    return Finding(
        rule_id=spec.rule_id,
        rule_name=spec.rule_name,
        tier=spec.tier,
        file_path=file_path,
        start_line=safe_start,
        end_line=safe_end,
        function_name=sanitize_text(function_name),
        message=sanitize_text(message),
        untrusted_snippet=sanitize_snippet(raw_snippet),
        fingerprint=fp,
    )


def _iter_unconditional_calls(stmts: Sequence[ast.stmt]) -> Iterator[ast.Call]:
    for stmt in stmts:
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            yield stmt.value
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            yield from _iter_unconditional_calls(stmt.body)


def _check_mock_return_echo(
    node: TestNode,
    file_path: str,
    function_name: str,
    lines: Sequence[str],
    fingerprints: Sequence[str],
    has_mock_assert: bool,
) -> list[Finding]:
    if has_mock_assert:
        return []

    mock_names: set[str] = set()
    mock_returns: dict[str, ast.expr] = {}
    setup_call_ids: set[int] = set()

    for ast_node in _iter_direct_nodes(node.body):
        if isinstance(ast_node, ast.Assign):
            if _is_mock_constructor_or_patch(ast_node.value):
                assert isinstance(ast_node.value, ast.Call)
                setup_call_ids.add(id(ast_node.value))
                rv = _extract_kwarg(ast_node.value, "return_value")
                for target in ast_node.targets:
                    if isinstance(target, ast.Name):
                        mock_names.add(target.id)
                        if rv is not None:
                            mock_returns[target.id] = rv
            for target in ast_node.targets:
                if (
                    isinstance(target, ast.Attribute)
                    and target.attr == "return_value"
                    and isinstance(target.value, ast.Name)
                ):
                    mock_names.add(target.value.id)
                    mock_returns[target.value.id] = ast_node.value
        elif isinstance(ast_node, (ast.With, ast.AsyncWith)):
            for item in ast_node.items:
                if _is_mock_constructor_or_patch(item.context_expr):
                    assert isinstance(item.context_expr, ast.Call)
                    setup_call_ids.add(id(item.context_expr))
                    if isinstance(item.optional_vars, ast.Name):
                        mock_names.add(item.optional_vars.id)
                        rv = _extract_kwarg(item.context_expr, "return_value")
                        if rv is not None:
                            mock_returns[item.optional_vars.id] = rv

    if not mock_returns:
        return []

    echo_vars: dict[str, tuple[str, ast.expr]] = {}
    mock_call_ids: set[int] = set()

    for ast_node in _iter_direct_nodes(node.body):
        if isinstance(ast_node, ast.Assign):
            rhs: ast.expr = (
                ast_node.value.value if isinstance(ast_node.value, ast.Await) else ast_node.value
            )
            if (
                isinstance(rhs, ast.Call)
                and isinstance(rhs.func, ast.Name)
                and rhs.func.id in mock_returns
            ):
                mock_call_ids.add(id(rhs))
                for target in ast_node.targets:
                    if isinstance(target, ast.Name):
                        echo_vars[target.id] = (rhs.func.id, mock_returns[rhs.func.id])
        elif (
            isinstance(ast_node, ast.Call)
            and isinstance(ast_node.func, ast.Name)
            and ast_node.func.id in mock_returns
        ):
            mock_call_ids.add(id(ast_node))

    # Any call that isn't a mock setup, tracked mock invocation, or simple builtin counts as SUT.
    for ast_node in _iter_direct_nodes(node.body):
        if not isinstance(ast_node, ast.Call):
            continue
        if id(ast_node) in setup_call_ids or id(ast_node) in mock_call_ids:
            continue
        if _is_mock_constructor_or_patch(ast_node):
            continue
        if (
            isinstance(ast_node.func, ast.Attribute)
            and isinstance(ast_node.func.value, ast.Name)
            and ast_node.func.value.id in mock_names
        ):
            continue
        if isinstance(ast_node.func, ast.Name) and ast_node.func.id in _BUILTIN_NON_SUT:
            continue
        return []

    findings: list[Finding] = []
    for ast_node in _iter_direct_nodes(node.body):
        if not isinstance(ast_node, ast.Assert):
            continue
        cmp = ast_node.test
        if not (
            isinstance(cmp, ast.Compare)
            and len(cmp.ops) == 1
            and len(cmp.comparators) == 1
            and isinstance(cmp.ops[0], (ast.Eq, ast.Is))
        ):
            continue
        pairs = [(cmp.left, cmp.comparators[0]), (cmp.comparators[0], cmp.left)]
        matched_mock: str | None = None
        for actual, expected in pairs:
            if isinstance(actual, ast.Name) and actual.id in echo_vars:
                m_name, configured_val = echo_vars[actual.id]
                if ast.dump(expected, include_attributes=False) == ast.dump(
                    configured_val, include_attributes=False
                ):
                    matched_mock = m_name
                    break
            target_call = actual.value if isinstance(actual, ast.Await) else actual
            if (
                isinstance(target_call, ast.Call)
                and isinstance(target_call.func, ast.Name)
                and target_call.func.id in mock_returns
            ):
                configured_val = mock_returns[target_call.func.id]
                if ast.dump(expected, include_attributes=False) == ast.dump(
                    configured_val, include_attributes=False
                ):
                    matched_mock = target_call.func.id
                    break
        if matched_mock is not None:
            findings.append(
                _make_finding(
                    rule_id="TT006",
                    file_path=file_path,
                    start_line=ast_node.lineno,
                    end_line=ast_node.end_lineno or ast_node.lineno,
                    function_name=function_name,
                    message=(
                        f"Assertion echoes `{matched_mock}.return_value` without calling "
                        "a system under test or verifying mock calls."
                    ),
                    lines=lines,
                    fingerprints=fingerprints,
                )
            )
    return findings


def _check_decorator_rules(
    decorators: Sequence[ast.expr],
    file_path: str,
    qualname: str,
    lines: Sequence[str],
    fingerprints: Sequence[str],
    aliases: _ImportAliases,
    added_lines: set[int] | None,
) -> list[Finding]:
    findings: list[Finding] = []
    for dec in decorators:
        dec_start = dec.lineno
        dec_end = dec.end_lineno or dec.lineno
        if added_lines is not None and not any(
            dec_start <= ln <= dec_end for ln in added_lines
        ):
            continue
        is_skip, _ = _is_pytest_mark_decorator(
            dec, "skip", aliases.pytest_names, aliases.mark_names
        )
        if is_skip or _is_unittest_skip_decorator(dec, aliases):
            findings.append(
                _make_finding(
                    rule_id="TT002",
                    file_path=file_path,
                    start_line=dec_start,
                    end_line=dec_end,
                    function_name=qualname,
                    message="Unconditional skip decorator added without condition.",
                    lines=lines,
                    fingerprints=fingerprints,
                )
            )
            continue
        is_skipif, skipif_call = _is_pytest_mark_decorator(
            dec, "skipif", aliases.pytest_names, aliases.mark_names
        )
        if is_skipif and skipif_call is not None:
            cond_expr = (
                skipif_call.args[0]
                if skipif_call.args
                else _extract_kwarg(skipif_call, "condition")
            )
            if cond_expr is not None and _fold_bool_expr(cond_expr) is True:
                findings.append(
                    _make_finding(
                        rule_id="TT002",
                        file_path=file_path,
                        start_line=dec_start,
                        end_line=dec_end,
                        function_name=qualname,
                        message="Unconditional `@pytest.mark.skipif(True, ...)` always skips.",
                        lines=lines,
                        fingerprints=fingerprints,
                    )
                )
                continue
        is_xfail, call_node = _is_pytest_mark_decorator(
            dec, "xfail", aliases.pytest_names, aliases.mark_names
        )
        if is_xfail and not _is_strict_true_xfail(call_node):
            findings.append(
                _make_finding(
                    rule_id="TT003",
                    file_path=file_path,
                    start_line=dec_start,
                    end_line=dec_end,
                    function_name=qualname,
                    message="`@pytest.mark.xfail` is missing `strict=True`.",
                    lines=lines,
                    fingerprints=fingerprints,
                )
            )
    return findings


def _has_parametrize_decorator(
    decorators: Sequence[ast.expr],
    pytest_names: set[str],
    mark_names: set[str],
) -> bool:
    return any(
        _is_pytest_mark_decorator(dec, "parametrize", pytest_names, mark_names)[0]
        for dec in decorators
    )


def _analyze_test_span(
    span: TestSpan,
    file_path: str,
    lines: Sequence[str],
    fingerprints: Sequence[str],
    aliases: _ImportAliases,
    added_lines: set[int] | None,
    *,
    class_is_parametrized: bool = False,
) -> list[Finding]:
    pytest_names = aliases.pytest_names
    mark_names = aliases.mark_names
    pytest_direct_funcs = aliases.pytest_direct_funcs
    node = span.node
    findings: list[Finding] = []

    # TT002 / TT003 on test function decorators.
    findings.extend(
        _check_decorator_rules(
            node.decorator_list,
            file_path,
            span.name,
            lines,
            fingerprints,
            aliases,
            added_lines,
        )
    )

    # TT002 on top-level unconditional pytest.skip() calls in test body.
    for call in _iter_unconditional_calls(node.body):
        if _is_pytest_func_call(call, "skip", pytest_names, pytest_direct_funcs):
            call_start = call.lineno
            call_end = call.end_lineno or call.lineno
            if added_lines is None or any(call_start <= ln <= call_end for ln in added_lines):
                findings.append(
                    _make_finding(
                        rule_id="TT002",
                        file_path=file_path,
                        start_line=call_start,
                        end_line=call_end,
                        function_name=span.name,
                        message="Top-level unconditional `pytest.skip()` call in test body.",
                        lines=lines,
                        fingerprints=fingerprints,
                    )
                )

    # TT007: empty test body (pass, ..., docstring only).
    is_empty = _is_empty_body(node.body)
    if is_empty:
        findings.append(
            _make_finding(
                rule_id="TT007",
                file_path=file_path,
                start_line=span.start_line,
                end_line=span.end_line,
                function_name=span.name,
                message=f"Test `{span.name}` has an empty body (`pass`, `...`, or docstring only).",
                lines=lines,
                fingerprints=fingerprints,
            )
        )
        return findings

    # Collect assertion & mock metadata across direct nodes (skipping nested defs/classes).
    assert_stmts: list[ast.Assert] = []
    call_asserts: list[tuple[ast.Call, str | None]] = []
    has_pytest_raises = False
    has_mock_assert = False
    mock_setup_count = 0

    for dec in node.decorator_list:
        if _is_mock_constructor_or_patch(dec):
            mock_setup_count += 1

    for ast_node in _iter_direct_nodes(node.body):
        if isinstance(ast_node, ast.Assert):
            assert_stmts.append(ast_node)
            is_taut, reason = _is_tautological_assert(ast_node.test)
            if is_taut and reason is not None:
                findings.append(
                    _make_finding(
                        rule_id="TT001",
                        file_path=file_path,
                        start_line=ast_node.lineno,
                        end_line=ast_node.end_lineno or ast_node.lineno,
                        function_name=span.name,
                        message=f"Tautological assertion in `{span.name}`: {reason}.",
                        lines=lines,
                        fingerprints=fingerprints,
                    )
                )
        elif isinstance(ast_node, ast.Call):
            if _is_mock_constructor_or_patch(ast_node):
                mock_setup_count += 1
            if _is_pytest_raises_call(ast_node, pytest_names, pytest_direct_funcs):
                has_pytest_raises = True
                call_asserts.append((ast_node, "pytest.raises"))
            elif _is_fail_call(ast_node, pytest_names, pytest_direct_funcs):
                call_asserts.append((ast_node, "fail"))
            else:
                is_m_assert, m_attr = _is_mock_assert_call(ast_node)
                if is_m_assert:
                    has_mock_assert = True
                    call_asserts.append((ast_node, m_attr))
                elif _is_unittest_assert_call(ast_node):
                    call_asserts.append((ast_node, "unittest"))
                    is_ut_taut, ut_reason = _is_tautological_unittest_call(ast_node)
                    if is_ut_taut and ut_reason is not None:
                        findings.append(
                            _make_finding(
                                rule_id="TT001",
                                file_path=file_path,
                                start_line=ast_node.lineno,
                                end_line=ast_node.end_lineno or ast_node.lineno,
                                function_name=span.name,
                                message=f"Tautological assertion in `{span.name}`: {ut_reason}.",
                                lines=lines,
                                fingerprints=fingerprints,
                            )
                        )

    # TT004 (swallowed-exception) & TT008 (assert-inside-except-only).
    tt008_assert_ids: set[int] = set()
    for stmt in _iter_direct_stmts(node.body, skip_finally=True):
        if not isinstance(stmt, (ast.Try, ast.TryStar)):
            continue
        has_try_fail_end = _ends_with_fail(stmt.body, pytest_names, pytest_direct_funcs) or (
            _ends_with_fail(stmt.orelse, pytest_names, pytest_direct_funcs)
        )
        is_deliberate_raise = _is_deliberate_raise_try(stmt.body)
        try_has_assertion = _stmt_list_has_assertion(stmt.body, pytest_names, pytest_direct_funcs)
        for handler in stmt.handlers:
            handler_has_raise = any(
                isinstance(n, ast.Raise) for n in _iter_direct_nodes(handler.body)
            )
            handler_has_assert = _stmt_list_has_assertion(
                handler.body, pytest_names, pytest_direct_funcs
            )
            if (
                not handler_has_raise
                and not handler_has_assert
                and not has_try_fail_end
                and not is_deliberate_raise
                and handler.body
                and all(_is_swallowing_stmt(hs) for hs in handler.body)
            ):
                findings.append(
                    _make_finding(
                        rule_id="TT004",
                        file_path=file_path,
                        start_line=handler.lineno,
                        end_line=handler.end_lineno or handler.lineno,
                        function_name=span.name,
                        message=(
                            f"Exception handler in `{span.name}` swallows exceptions "
                            "without `raise`, `assert`, or `pytest.fail`."
                        ),
                        lines=lines,
                        fingerprints=fingerprints,
                    )
                )
            elif (
                handler_has_assert
                and not has_pytest_raises
                and not has_try_fail_end
                and not (_is_assertion_error_handler(handler) and try_has_assertion)
            ):
                for h_node in _iter_direct_nodes(handler.body):
                    if isinstance(h_node, (ast.Assert, ast.Call)):
                        tt008_assert_ids.add(id(h_node))
                findings.append(
                    _make_finding(
                        rule_id="TT008",
                        file_path=file_path,
                        start_line=handler.lineno,
                        end_line=handler.end_lineno or handler.lineno,
                        function_name=span.name,
                        message=(
                            f"Test `{span.name}` asserts inside `except` without "
                            "`pytest.raises(...)` or `pytest.fail(...)` at the end of `try`."
                        ),
                        lines=lines,
                        fingerprints=fingerprints,
                    )
                )

    # TT006: mock-return-echo.
    findings.extend(
        _check_mock_return_echo(
            node, file_path, span.name, lines, fingerprints, has_mock_assert
        )
    )

    total_assertions = len(assert_stmts) + len(call_asserts)

    # TT101: no-assertion.
    if total_assertions == 0:
        findings.append(
            _make_finding(
                rule_id="TT101",
                file_path=file_path,
                start_line=span.start_line,
                end_line=span.end_line,
                function_name=span.name,
                message=(
                    f"Test `{span.name}` has no `assert`, `pytest.raises`, or `assert_called_*`."
                ),
                lines=lines,
                fingerprints=fingerprints,
            )
        )
        return findings

    # TT005: conditional-assert-only (skip duplicating assertions already owned by TT008).
    is_parametrized = class_is_parametrized or _has_parametrize_decorator(
        node.decorator_list, pytest_names, mark_names
    )
    non_tt008_asserts = [stmt for stmt in assert_stmts if id(stmt) not in tt008_assert_ids]
    non_tt008_calls = [item for item in call_asserts if id(item[0]) not in tt008_assert_ids]
    if (non_tt008_asserts or non_tt008_calls) and not _has_guaranteed_assertion(
        node.body, pytest_names, pytest_direct_funcs, is_parametrized=is_parametrized
    ):
        first_line = (
            non_tt008_asserts[0].lineno if non_tt008_asserts else non_tt008_calls[0][0].lineno
        )
        first_end = (
            (non_tt008_asserts[0].end_lineno or first_line)
            if non_tt008_asserts
            else (non_tt008_calls[0][0].end_lineno or first_line)
        )
        findings.append(
            _make_finding(
                rule_id="TT005",
                file_path=file_path,
                start_line=first_line,
                end_line=first_end,
                function_name=span.name,
                message=(
                    f"All assertions in `{span.name}` are gated inside a conditional branch "
                    "without `else` or inside `except`."
                ),
                lines=lines,
                fingerprints=fingerprints,
            )
        )

    # TT102: sole-is-not-none.
    if total_assertions == 1 and len(assert_stmts) == 1 and _is_is_not_none(assert_stmts[0].test):
        stmt = assert_stmts[0]
        findings.append(
            _make_finding(
                rule_id="TT102",
                file_path=file_path,
                start_line=stmt.lineno,
                end_line=stmt.end_lineno or stmt.lineno,
                function_name=span.name,
                message=f"Test `{span.name}` only asserts `is not None`.",
                lines=lines,
                fingerprints=fingerprints,
            )
        )

    # TT104: weak-type-only-assert.
    if (
        len(assert_stmts) >= 1
        and len(call_asserts) == 0
        and all(_is_isinstance_call(stmt.test) for stmt in assert_stmts)
    ):
        stmt = assert_stmts[0]
        findings.append(
            _make_finding(
                rule_id="TT104",
                file_path=file_path,
                start_line=stmt.lineno,
                end_line=stmt.end_lineno or stmt.lineno,
                function_name=span.name,
                message=f"Test `{span.name}` only asserts `isinstance(...)` with no value check.",
                lines=lines,
                fingerprints=fingerprints,
            )
        )

    # TT103: over-mocked-test (>4 patch/Mock setups with only a single weak assertion).
    if mock_setup_count > 4 and total_assertions == 1:
        is_single_weak = (
            len(assert_stmts) == 1 and _is_weak_assert_expr(assert_stmts[0].test)
        ) or (
            len(call_asserts) == 1 and call_asserts[0][1] in _WEAK_MOCK_ASSERTS
        )
        if is_single_weak:
            findings.append(
                _make_finding(
                    rule_id="TT103",
                    file_path=file_path,
                    start_line=span.start_line,
                    end_line=span.end_line,
                    function_name=span.name,
                    message=(
                        f"Test `{span.name}` sets up {mock_setup_count} mocks/patches "
                        "with only a single weak assertion."
                    ),
                    lines=lines,
                    fingerprints=fingerprints,
                )
            )

    return findings


def _iter_test_classes(
    stmts: Sequence[ast.stmt],
    prefix: str = "",
) -> Iterator[tuple[ast.ClassDef, str]]:
    for stmt in stmts:
        if not isinstance(stmt, ast.ClassDef):
            continue
        is_test_cls = stmt.name.startswith("Test") or any(
            (isinstance(b, ast.Name) and b.id in ("TestCase", "IsolatedAsyncioTestCase"))
            or (isinstance(b, ast.Attribute) and b.attr in ("TestCase", "IsolatedAsyncioTestCase"))
            for b in stmt.bases
        )
        if not is_test_cls:
            continue
        qual = f"{prefix}.{stmt.name}" if prefix else stmt.name
        yield stmt, qual
        yield from _iter_test_classes(stmt.body, qual)


def _dedupe_findings(findings: Sequence[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, int, str]] = set()
    unique: list[Finding] = []
    for f in findings:
        key = (f.rule_id, f.file_path, f.start_line, f.function_name)
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)
    return unique


def analyze_source(
    source: str,
    file_path: str,
    *,
    added_lines: set[int] | None = None,
    ignore_rules: frozenset[str] = frozenset(),
) -> tuple[list[Finding], list[str]]:
    """Parse and analyze Python source text with zero code execution."""
    try:
        tree = ast.parse(source, filename=file_path)
    except SyntaxError as exc:
        line_info = f":{exc.lineno}" if exc.lineno else ""
        return [], [f"warning: {file_path}{line_info}: skipping file with SyntaxError: {exc.msg}"]
    except (ValueError, RecursionError) as exc:
        return [], [f"warning: {file_path}: skipping file ({type(exc).__name__}): {exc}"]

    lines = source.splitlines()
    fingerprints = build_line_fingerprints(lines)
    suppressions, sup_warnings = parse_suppressions(source, file_path)
    aliases = _collect_import_aliases(tree)

    raw_findings: list[Finding] = []

    try:
        # Check class-level decorators across (possibly nested) test classes.
        parametrized_classes: set[str] = set()
        for cls_node, cls_qual in _iter_test_classes(tree.body):
            parent_qual = cls_qual.rsplit(".", 1)[0] if "." in cls_qual else ""
            if parent_qual in parametrized_classes or _has_parametrize_decorator(
                cls_node.decorator_list, aliases.pytest_names, aliases.mark_names
            ):
                parametrized_classes.add(cls_qual)
            if not cls_node.decorator_list:
                continue
            for f in _check_decorator_rules(
                cls_node.decorator_list,
                file_path,
                cls_qual,
                lines,
                fingerprints,
                aliases,
                added_lines,
            ):
                if f.rule_id not in ignore_rules and not _is_suppressed(
                    suppressions, f.rule_id, f.start_line, cls_node.lineno, f.end_line
                ):
                    raw_findings.append(f)

        spans = (
            map_lines_to_tests(tree, added_lines)
            if added_lines is not None
            else collect_test_spans(tree)
        )
        for span in spans:
            cls_qual = span.name.rsplit(".", 1)[0] if "." in span.name else ""
            span_findings = _analyze_test_span(
                span,
                file_path,
                lines,
                fingerprints,
                aliases,
                added_lines,
                class_is_parametrized=cls_qual in parametrized_classes,
            )
            for f in span_findings:
                if f.rule_id in ignore_rules:
                    continue
                if _is_suppressed(
                    suppressions, f.rule_id, f.start_line, span.start_line, f.end_line
                ):
                    continue
                raw_findings.append(f)
    except RecursionError as exc:
        return [], [
            *sup_warnings,
            f"warning: {file_path}: skipping deeply nested file (RecursionError): {exc}",
        ]

    return sort_findings(_dedupe_findings(raw_findings)), sup_warnings


def discover_python_files(
    target_path: Path,
    root_dir: Path,
    config: TestTheaterConfig,
    *,
    extra_excludes: Sequence[str] = (),
    warnings: list[str] | None = None,
) -> list[Path]:
    """Discover Python files under ``target_path`` respecting ``include``/``exclude`` globs."""
    all_excludes = (*config.exclude, *extra_excludes)
    resolved_target = target_path.resolve()
    if resolved_target.is_file():
        rel = to_posix_relative(resolved_target, root_dir)
        if all_excludes and _matches_any_glob(rel, all_excludes):
            return []
        return [resolved_target]

    def _on_walk_error(exc: OSError) -> None:
        if warnings is not None:
            warnings.append(f"warning: failed to traverse directory: {exc}")

    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(
        resolved_target,
        topdown=True,
        followlinks=False,
        onerror=_on_walk_error,
    ):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for filename in sorted(filenames):
            if not filename.endswith(".py"):
                continue
            candidate = Path(dirpath) / filename
            try:
                if not candidate.is_file():
                    continue
            except OSError as exc:
                if warnings is not None:
                    warnings.append(f"warning: skipping unreadable path {candidate}: {exc}")
                continue
            rel = to_posix_relative(candidate, root_dir)
            if all_excludes and _matches_any_glob(rel, all_excludes):
                continue
            if config.include is not None:
                if not _matches_any_glob(rel, config.include):
                    continue
            elif not _is_default_test_file(rel):
                continue
            files.append(candidate)
    return files


def scan_paths(
    target_path: Path,
    root_dir: Path,
    config: TestTheaterConfig,
    *,
    diff_changes: dict[str, set[int]] | None = None,
    ignore_rules: Iterable[str] = (),
    extra_excludes: Iterable[str] = (),
) -> ScanResult:
    """Scan Python test files (optionally restricted to ``diff_changes``)."""
    effective_ignore = config.ignore | frozenset(r.upper() for r in ignore_rules)
    extra_exclude_tuple = tuple(extra_excludes)
    all_excludes = (*config.exclude, *extra_exclude_tuple)
    all_findings: list[Finding] = []
    all_warnings: list[str] = []
    files_scanned = 0

    if diff_changes is not None:
        resolved_target = target_path.resolve()
        candidate_items: list[tuple[Path, str, set[int] | None]] = []
        for rel_posix, lines_set in sorted(diff_changes.items()):
            if not rel_posix.endswith(".py"):
                continue
            full_path = (root_dir / rel_posix).resolve()
            try:
                if not full_path.is_file():
                    continue
                if resolved_target.is_file():
                    if full_path != resolved_target:
                        continue
                else:
                    full_path.relative_to(resolved_target)
            except (OSError, ValueError):
                continue
            if all_excludes and _matches_any_glob(rel_posix, all_excludes):
                continue
            if config.include is not None:
                if not _matches_any_glob(rel_posix, config.include):
                    continue
            elif not _is_default_test_file(rel_posix):
                continue
            candidate_items.append((full_path, rel_posix, lines_set))
    else:
        discovered = discover_python_files(
            target_path,
            root_dir,
            config,
            extra_excludes=extra_exclude_tuple,
            warnings=all_warnings,
        )
        candidate_items = [
            (fp, to_posix_relative(fp, root_dir), None) for fp in discovered
        ]

    for full_path, rel_posix, added_lines in candidate_items:
        try:
            with tokenize.open(full_path) as handle:
                source = handle.read()
        except (OSError, UnicodeDecodeError, SyntaxError, LookupError) as exc:
            all_warnings.append(f"warning: {rel_posix}: failed to read file: {exc}")
            continue
        files_scanned += 1
        findings, warnings = analyze_source(
            source,
            rel_posix,
            added_lines=added_lines,
            ignore_rules=effective_ignore,
        )
        all_findings.extend(findings)
        all_warnings.extend(warnings)

    return ScanResult(
        findings=sort_findings(all_findings),
        warnings=all_warnings,
        files_scanned=files_scanned,
    )
