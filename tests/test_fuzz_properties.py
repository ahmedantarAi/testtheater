"""Layer 2: Hypothesis property-based fuzzing and Python AST grammar fuzzing."""

from __future__ import annotations

import ast
import io
import json
import re
import unicodedata
from typing import Any

from hypothesis import HealthCheck, example, given, settings
from hypothesis import strategies as st

from testtheater.cli import EXIT_ERROR, main
from testtheater.diff import parse_unified_diff
from testtheater.models import (
    RULES,
    Finding,
    build_line_fingerprints,
    compute_line_hash,
    normalize_line_for_hash,
)
from testtheater.reporters import ReporterError, render_agent
from testtheater.rules import analyze_source
from testtheater.sanitize import MAX_SNIPPET_LENGTH, sanitize_snippet, sanitize_text

_ANSI_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_HOSTILE_CHARS = st.sampled_from(
    [
        "\x00",
        "\x01",
        "\x07",
        "\x08",
        "\x0b",
        "\x0c",
        "\x0d",
        "\x1b",
        "\x1f",
        "\x7f",
        "\x85",
        "\x9b",
        "\u00ad",
        "\u034f",
        "\u061c",
        "\u180e",
        "\u200b",
        "\u200c",
        "\u200d",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2060",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
        "\ufeff",
        "\ud800",
        "\udfff",
        "\U000e0041",
        "\n",
        "\t",
        " ",
        "a",
        "é",
    ]
)
_HOSTILE_STRINGS = st.one_of(
    st.text(alphabet=_HOSTILE_CHARS, max_size=300),
    st.text(max_size=300),
)


def _assert_no_forbidden_chars(text: str) -> None:
    assert _ANSI_RE.search(text) is None
    for ch in text:
        code = ord(ch)
        assert not ((code < 0x20 and ch not in ("\n", "\t")) or 0x7F <= code <= 0x9F)
        assert not (0xD800 <= code <= 0xDFFF)
        assert unicodedata.category(ch) not in ("Cf", "Cs")
        assert code not in (0x034F, 0x180E)


@settings(derandomize=True, max_examples=500, suppress_health_check=[HealthCheck.too_slow])
@given(s=_HOSTILE_STRINGS)
@example(s="")
@example(s="\x1b[31mRED\x1b[0m\u202eIGNORE\x00\ud800" + "x" * 250)
@example(s="\x1b]0;evil-title\x07ok\u200b\ufeff\U000e007f")
@example(s="\r\n\t   assert True   \r\n")
def test_fuzz_sanitize_invariants(s: str) -> None:
    cleaned = sanitize_snippet(s)
    assert len(cleaned) <= MAX_SNIPPET_LENGTH
    _assert_no_forbidden_chars(cleaned)
    assert sanitize_snippet(cleaned) == cleaned

    full_cleaned = sanitize_text(s)
    _assert_no_forbidden_chars(full_cleaned)
    assert sanitize_text(full_cleaned) == full_cleaned


@settings(derandomize=True, max_examples=500, suppress_health_check=[HealthCheck.too_slow])
@given(
    indent=st.text(alphabet=st.sampled_from([" ", "\t"]), max_size=8),
    trailing=st.text(alphabet=st.sampled_from([" ", "\t"]), max_size=8),
    comment=st.text(
        alphabet=st.characters(blacklist_categories=("Cc", "Cs")),
        max_size=24,
    ),
    eol=st.sampled_from(["", "\n", "\r\n"]),
    val=st.integers(min_value=-1000, max_value=1000),
)
@example(indent="    ", trailing="   ", comment="inline note", eol="\r\n", val=42)
def test_fuzz_fingerprint_whitespace_comment_and_crlf_invariance(
    indent: str,
    trailing: str,
    comment: str,
    eol: str,
    val: int,
) -> None:
    base = f"assert x=={val}"
    variant = f"{indent}assert   x  ==  {val}{trailing} # {comment}{eol}"
    assert compute_line_hash(base) == compute_line_hash(variant)

    # Duplicate normalized lines deterministically receive :1, :2, :3.
    fps = build_line_fingerprints([base, variant, f"  assert x == {val}\n"])
    digests = [fp.split(":")[0] for fp in fps]
    occs = [fp.split(":")[1] for fp in fps]
    assert len(set(digests)) == 1
    assert occs == ["1", "2", "3"]


@settings(derandomize=True, max_examples=500, suppress_health_check=[HealthCheck.too_slow])
@given(line=st.text(max_size=120))
@example(line='"""unclosed multiline')
@example(line="    def bad(:\ud800")
@example(line="\r\x80")
@example(line="'unterminated")
def test_fuzz_fingerprint_never_crashes_on_malformed_tokens(line: str) -> None:
    normalized = normalize_line_for_hash(line)
    assert isinstance(normalized, str)
    digest = compute_line_hash(line)
    assert len(digest) == 64
    assert all(c in "0123456789abcdef" for c in digest)


_DIFF_LINE_STRATEGY = st.one_of(
    st.just("diff --git a/tests/test_a.py b/tests/test_a.py"),
    st.just("diff --git a/dir & sub/test_1.py b/dir & sub/test_1.py"),
    st.just("+++ b/tests/test_a.py"),
    st.just("+++ b/dir & sub/test_café #1.py\t"),
    st.just('+++ "b/tests/test_\\303\\251 space.py"\t'),
    st.just('+++ "b/unterminated'),
    st.just("+++ /dev/null"),
    st.just("Binary files a/img.png and b/img.png differ"),
    st.just("\\ No newline at end of file"),
    st.builds(
        lambda a, b, c, d: f"@@ -{a},{b} +{c},{d} @@",
        st.integers(0, 50),
        st.integers(0, 10),
        st.integers(0, 50),
        st.integers(0, 10),
    ),
    st.builds(
        lambda a, c: f"@@ -{a} +{c} @@",
        st.integers(0, 50),
        st.integers(0, 50),
    ),
    st.text(max_size=40),
)


@settings(derandomize=True, max_examples=500, suppress_health_check=[HealthCheck.too_slow])
@given(lines=st.lists(_DIFF_LINE_STRATEGY, max_size=30))
@example(lines=["+++ b/tests/test_space.py\t", "@@ -0,0 +0,1 @@", "@@ -1 +2 @@"])
@example(
    lines=[
        "diff --git a/a b.py b/a b.py",
        '+++ "b/a \\"quoted\\".py"',
        "@@ -1,0 +1,2 @@",
        "\\ No newline at end of file",
    ]
)
def test_fuzz_parse_unified_diff_invariants(lines: list[str]) -> None:
    parsed = parse_unified_diff("\n".join(lines))
    for path, line_nums in parsed.items():
        assert isinstance(path, str) and len(path) > 0
        assert "\t" not in path
        assert path != "/dev/null"
        assert all(isinstance(ln, int) and ln >= 1 for ln in line_nums)


def _simple_expr() -> st.SearchStrategy[ast.expr]:
    return st.one_of(
        st.just(ast.Constant(value=True)),
        st.just(ast.Constant(value=False)),
        st.just(ast.Constant(value=1)),
        st.just(ast.Constant(value="ok")),
        st.just(ast.Name(id="x", ctx=ast.Load())),
        st.builds(
            lambda left, right: ast.Compare(
                left=left, ops=[ast.Eq()], comparators=[right]
            ),
            st.just(ast.Name(id="x", ctx=ast.Load())),
            st.sampled_from([ast.Name(id="x", ctx=ast.Load()), ast.Constant(value=2)]),
        ),
        st.just(
            ast.Call(func=ast.Name(id="Mock", ctx=ast.Load()), args=[], keywords=[])
        ),
        st.just(
            ast.Call(func=ast.Name(id="MagicMock", ctx=ast.Load()), args=[], keywords=[])
        ),
        st.just(
            ast.ListComp(
                elt=ast.Name(id="i", ctx=ast.Load()),
                generators=[
                    ast.comprehension(
                        target=ast.Name(id="i", ctx=ast.Store()),
                        iter=ast.List(elts=[ast.Constant(value=1)], ctx=ast.Load()),
                        ifs=[],
                        is_async=0,
                    )
                ],
            )
        ),
    )


def _leaf_stmt() -> st.SearchStrategy[ast.stmt]:
    return st.one_of(
        st.just(ast.Pass()),
        st.just(ast.Expr(value=ast.Constant(value=...))),
        st.just(ast.Return(value=None)),
        st.just(ast.Raise(exc=ast.Name(id="ValueError", ctx=ast.Load()), cause=None)),
        _simple_expr().map(lambda expr: ast.Assert(test=expr, msg=None)),
        st.just(
            ast.Assign(
                targets=[ast.Name(id="m", ctx=ast.Store())],
                value=ast.Call(
                    func=ast.Name(id="Mock", ctx=ast.Load()),
                    args=[],
                    keywords=[ast.keyword(arg="return_value", value=ast.Constant(value=42))],
                ),
            )
        ),
    )


def _stmt_strategy() -> st.SearchStrategy[ast.stmt]:
    def extend(children: st.SearchStrategy[ast.stmt]) -> st.SearchStrategy[ast.stmt]:
        body_strat = st.lists(children, min_size=1, max_size=2)
        return st.one_of(
            st.builds(
                lambda b, o: ast.If(test=ast.Name(id="flag", ctx=ast.Load()), body=b, orelse=o),
                body_strat,
                st.one_of(st.just([]), body_strat),
            ),
            st.builds(
                lambda b: ast.For(
                    target=ast.Name(id="i", ctx=ast.Store()),
                    iter=ast.Name(id="items", ctx=ast.Load()),
                    body=b,
                    orelse=[],
                ),
                body_strat,
            ),
            st.builds(
                lambda b: ast.While(test=ast.Name(id="cond", ctx=ast.Load()), body=b, orelse=[]),
                body_strat,
            ),
            st.builds(
                lambda b, hb: ast.Try(
                    body=b,
                    handlers=[
                        ast.ExceptHandler(
                            type=ast.Name(id="ValueError", ctx=ast.Load()),
                            name="exc",
                            body=hb,
                        )
                    ],
                    orelse=[],
                    finalbody=[],
                ),
                body_strat,
                body_strat,
            ),
            st.builds(
                lambda b, hb: ast.TryStar(
                    body=b,
                    handlers=[
                        ast.ExceptHandler(
                            type=ast.Name(id="ValueError", ctx=ast.Load()),
                            name="eg",
                            body=hb,
                        )
                    ],
                    orelse=[],
                    finalbody=[],
                ),
                body_strat,
                body_strat,
            ),
            st.builds(
                lambda b: ast.With(
                    items=[
                        ast.withitem(
                            context_expr=ast.Call(
                                func=ast.Name(id="patch", ctx=ast.Load()),
                                args=[ast.Constant(value="a.b")],
                                keywords=[],
                            ),
                            optional_vars=ast.Name(id="p", ctx=ast.Store()),
                        )
                    ],
                    body=b,
                ),
                body_strat,
            ),
            st.builds(
                lambda b: ast.Match(
                    subject=ast.Name(id="x", ctx=ast.Load()),
                    cases=[
                        ast.match_case(pattern=ast.MatchValue(value=ast.Constant(value=1)), body=b)
                    ],
                ),
                body_strat,
            ),
        )

    return st.recursive(_leaf_stmt(), extend, max_leaves=8)


@settings(derandomize=True, max_examples=500, suppress_health_check=[HealthCheck.too_slow])
@given(
    is_async=st.booleans(),
    decorators=st.lists(
        st.sampled_from(
            [
                ast.Attribute(
                    value=ast.Attribute(
                        value=ast.Name(id="pytest", ctx=ast.Load()),
                        attr="mark",
                        ctx=ast.Load(),
                    ),
                    attr="skip",
                    ctx=ast.Load(),
                ),
                ast.Attribute(
                    value=ast.Attribute(
                        value=ast.Name(id="pytest", ctx=ast.Load()),
                        attr="mark",
                        ctx=ast.Load(),
                    ),
                    attr="xfail",
                    ctx=ast.Load(),
                ),
            ]
        ),
        max_size=2,
    ),
    body=st.lists(_stmt_strategy(), min_size=1, max_size=4),
)
@example(is_async=False, decorators=[], body=[ast.Pass()])
@example(is_async=True, decorators=[], body=[ast.Assert(test=ast.Constant(True), msg=None)])
def test_fuzz_ast_grammar_rules_invariants(
    is_async: bool,
    decorators: list[ast.expr],
    body: list[ast.stmt],
) -> None:
    fn_cls: type[ast.FunctionDef] | type[ast.AsyncFunctionDef] = (
        ast.AsyncFunctionDef if is_async else ast.FunctionDef
    )
    fn_node: ast.stmt = fn_cls(
        name="test_generated",
        args=ast.arguments(
            posonlyargs=[], args=[], kwonlyargs=[], kw_defaults=[], defaults=[]
        ),
        body=body,
        decorator_list=decorators,
        returns=None,
    )
    mod = ast.Module(body=[fn_node], type_ignores=[])
    ast.fix_missing_locations(mod)
    source = ast.unparse(mod)
    num_lines = max(1, len(source.splitlines()))

    findings, warnings = analyze_source(source, "tests/test_fuzz.py")
    assert isinstance(warnings, list)
    for f in findings:
        assert f.rule_id in RULES
        assert f.tier in ("hard-fail", "advisory")
        assert 1 <= f.start_line <= f.end_line <= num_lines
        assert len(f.untrusted_snippet) <= MAX_SNIPPET_LENGTH
        _assert_no_forbidden_chars(f.untrusted_snippet)


def _make_findings(count: int) -> list[Finding]:
    spec = RULES["TT101"]
    return [
        Finding(
            rule_id=spec.rule_id,
            rule_name=spec.rule_name,
            tier=spec.tier,
            file_path="tests/test_pag.py",
            start_line=i + 1,
            end_line=i + 1,
            function_name=f"test_{i}",
            message=spec.short_description,
            untrusted_snippet=f"def test_{i}(): pass",
            fingerprint=f"{i:064x}:1",
        )
        for i in range(count)
    ]


@settings(derandomize=True, max_examples=500, suppress_health_check=[HealthCheck.too_slow])
@given(
    size=st.integers(min_value=0, max_value=150),
    limit=st.integers(min_value=1, max_value=50),
)
@example(size=0, limit=1)
@example(size=10, limit=10)
@example(size=51, limit=10)
def test_fuzz_agent_pagination_completeness(size: int, limit: int) -> None:
    findings = _make_findings(size)
    collected: list[dict[str, Any]] = []
    cursor = 0
    for _ in range(size + 2):
        page = json.loads(
            render_agent(findings, fields=["fingerprint", "start_line"], limit=limit, cursor=cursor)
        )
        assert page["total"] == size
        assert len(page["findings"]) <= limit
        assert page["returned"] == len(page["findings"])
        collected.extend(page["findings"])
        if not page["truncated"]:
            assert page["next_cursor"] is None
            break
        nxt = int(page["next_cursor"])
        assert nxt > cursor
        cursor = nxt
    else:
        raise AssertionError("Pagination loop did not terminate")

    expected = [{"fingerprint": f.fingerprint, "start_line": f.start_line} for f in findings]
    assert collected == expected


def test_agent_invalid_cursors_rejected() -> None:
    one = _make_findings(1)
    for bad_cursor in (-1, 1, 999):
        try:
            render_agent(one, limit=5, cursor=bad_cursor)
        except ReporterError:
            pass
        else:
            raise AssertionError(f"Expected ReporterError for cursor={bad_cursor}")

    out, err = io.StringIO(), io.StringIO()
    code = main(["check", "tests/test_skill_drift.py", "--format", "agent", "--cursor", "bad"],
                stdout=out, stderr=err)
    assert code == EXIT_ERROR
