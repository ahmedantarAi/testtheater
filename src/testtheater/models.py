"""Canonical data models, JSON Schema Draft 2020-12, JSONL, and line fingerprinting."""

from __future__ import annotations

import hashlib
import io
import json
import tokenize
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

from testtheater import SCHEMA_VERSION, __version__

Tier = Literal["hard-fail", "advisory"]

FINDING_FIELDS: tuple[str, ...] = (
    "schema_version",
    "rule_id",
    "rule_name",
    "tier",
    "file_path",
    "start_line",
    "end_line",
    "function_name",
    "message",
    "untrusted_snippet",
    "fingerprint",
)

_SKIP_TOKEN_TYPES = frozenset(
    {
        tokenize.ENCODING,
        tokenize.ENDMARKER,
        tokenize.INDENT,
        tokenize.DEDENT,
        tokenize.NEWLINE,
        tokenize.NL,
        tokenize.COMMENT,
    }
)


@dataclass(frozen=True, slots=True)
class RuleSpec:
    """Metadata for a single static analysis rule."""

    rule_id: str
    rule_name: str
    tier: Tier
    short_description: str
    help_text: str


RULES: dict[str, RuleSpec] = {
    "TT001": RuleSpec(
        rule_id="TT001",
        rule_name="tautological-assert",
        tier="hard-fail",
        short_description="Assertion is always true (tautological).",
        help_text=(
            "Replace always-true assertions such as `assert True`, `assert not False`, "
            "`assert x == x`, `assert cond or True`, or `assert (cond, 'msg')` with a "
            "meaningful check against expected behavior."
        ),
    ),
    "TT002": RuleSpec(
        rule_id="TT002",
        rule_name="unconditional-skip",
        tier="hard-fail",
        short_description="Test is unconditionally skipped.",
        help_text=(
            "Remove unconditional `@pytest.mark.skip` or top-level `pytest.skip()` calls, "
            "or gate them behind `@pytest.mark.skipif(...)` or a runtime condition."
        ),
    ),
    "TT003": RuleSpec(
        rule_id="TT003",
        rule_name="loose-xfail",
        tier="hard-fail",
        short_description="`@pytest.mark.xfail` is missing `strict=True`.",
        help_text=(
            "Pass `strict=True` to `@pytest.mark.xfail(...)` so unexpected passes fail CI "
            "instead of silently hiding fixed or broken assertions."
        ),
    ),
    "TT004": RuleSpec(
        rule_id="TT004",
        rule_name="swallowed-exception",
        tier="hard-fail",
        short_description="Exception handler swallows exceptions without failing or re-raising.",
        help_text=(
            "Remove the broad swallowing `try`/`except`, re-raise the exception, assert on "
            "the failure, or call `pytest.fail(...)` / `pytest.raises(...)`."
        ),
    ),
    "TT005": RuleSpec(
        rule_id="TT005",
        rule_name="conditional-assert-only",
        tier="hard-fail",
        short_description="All assertions are gated inside a conditional branch or `except`.",
        help_text=(
            "Ensure at least one assertion executes unconditionally, or assert in both "
            "`if`/`else` branches so the test cannot pass without checking anything."
        ),
    ),
    "TT006": RuleSpec(
        rule_id="TT006",
        rule_name="mock-return-echo",
        tier="hard-fail",
        short_description="Test asserts a mock's configured `return_value` without calling SUT.",
        help_text=(
            "Invoke the system under test and assert on its behavior or verify interactions "
            "with `assert_called_*`, instead of echoing a mock's own `return_value`."
        ),
    ),
    "TT007": RuleSpec(
        rule_id="TT007",
        rule_name="empty-test-body",
        tier="hard-fail",
        short_description="Test function body is empty (`pass`, `...`, or docstring only).",
        help_text="Implement real assertions for the test or remove the empty stub.",
    ),
    "TT008": RuleSpec(
        rule_id="TT008",
        rule_name="assert-inside-except-only",
        tier="hard-fail",
        short_description="Asserts inside `except` without `pytest.raises` or `pytest.fail`.",
        help_text=(
            "Use `with pytest.raises(...)` or add `pytest.fail(...)` at the end of the "
            "`try` block so the test fails if no exception is raised."
        ),
    ),
    "TT101": RuleSpec(
        rule_id="TT101",
        rule_name="no-assertion",
        tier="advisory",
        short_description="Test contains no assertion, `pytest.raises`, or `assert_called_*`.",
        help_text=(
            "Add an assertion verifying observable state, return value, exception, or "
            "expected mock call."
        ),
    ),
    "TT102": RuleSpec(
        rule_id="TT102",
        rule_name="sole-is-not-none",
        tier="advisory",
        short_description="Test's only assertion is `assert x is not None`.",
        help_text="Assert expected content, fields, or invariants in addition to non-None.",
    ),
    "TT103": RuleSpec(
        rule_id="TT103",
        rule_name="over-mocked-test",
        tier="advisory",
        short_description="Test sets up >4 mocks/patches with only a single weak assertion.",
        help_text=(
            "Reduce mocking or strengthen assertions to verify meaningful behavior instead "
            "of heavily mocked plumbing."
        ),
    ),
    "TT104": RuleSpec(
        rule_id="TT104",
        rule_name="weak-type-only-assert",
        tier="advisory",
        short_description="Test asserts only `isinstance(...)` with no value check.",
        help_text="Assert on actual values or properties in addition to type checks.",
    ),
}


@dataclass(frozen=True, slots=True)
class Finding:
    """Canonical finding emitted across text, JSON, JSONL, agent, and SARIF reporters."""

    rule_id: str
    rule_name: str
    tier: Tier
    file_path: str
    start_line: int
    end_line: int
    function_name: str
    message: str
    untrusted_snippet: str
    fingerprint: str
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        """Serialize this finding to a canonical JSON-compatible dictionary."""
        return asdict(self)

    def to_jsonl_line(self) -> str:
        """Serialize this finding to a single compact JSONL line."""
        return json.dumps(self.to_dict(), separators=(",", ":"), ensure_ascii=True)


FINDING_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "testtheater Finding",
    "type": "object",
    "additionalProperties": False,
    "required": list(FINDING_FIELDS),
    "properties": {
        "schema_version": {"type": "string", "const": SCHEMA_VERSION},
        "rule_id": {"type": "string", "pattern": "^TT[0-9]{3}$"},
        "rule_name": {"type": "string", "minLength": 1},
        "tier": {"type": "string", "enum": ["hard-fail", "advisory"]},
        "file_path": {"type": "string", "minLength": 1},
        "start_line": {"type": "integer", "minimum": 1},
        "end_line": {"type": "integer", "minimum": 1},
        "function_name": {"type": "string"},
        "message": {"type": "string", "minLength": 1},
        "untrusted_snippet": {"type": "string", "maxLength": 200},
        "fingerprint": {"type": "string", "pattern": "^[0-9a-f]{64}:[1-9][0-9]*$"},
    },
}

_FINDING_SCHEMA_DEF: dict[str, Any] = {
    key: value for key, value in FINDING_SCHEMA.items() if key != "$schema"
}

REPORT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "testtheater JSON Report",
    "type": "object",
    "additionalProperties": False,
    "required": ["schema_version", "tool", "version", "total", "findings"],
    "properties": {
        "schema_version": {"type": "string", "const": SCHEMA_VERSION},
        "tool": {"type": "string", "const": "testtheater"},
        "version": {"type": "string", "const": __version__},
        "total": {"type": "integer", "minimum": 0},
        "findings": {
            "type": "array",
            "items": {"$ref": "#/$defs/Finding"},
        },
    },
    "$defs": {
        "Finding": _FINDING_SCHEMA_DEF,
    },
}


def serialize_jsonl(findings: Sequence[Finding]) -> str:
    """Serialize findings as newline-delimited JSONL records."""
    if not findings:
        return ""
    return "\n".join(finding.to_jsonl_line() for finding in findings) + "\n"


def to_posix_relative(path: Path, root: Path) -> str:
    """Convert ``path`` to a repo-relative POSIX path string across OSes."""
    resolved_path = path.resolve()
    resolved_root = root.resolve()
    try:
        rel = resolved_path.relative_to(resolved_root)
        return rel.as_posix()
    except ValueError:
        return resolved_path.as_posix()


def normalize_line_for_hash(line: str) -> str:
    """Strip non-semantic whitespace while preserving whitespace inside string literals."""
    stripped_eol = line.rstrip("\r\n")
    try:
        tokens: list[str] = []
        for tok in tokenize.generate_tokens(io.StringIO(stripped_eol).readline):
            if tok.type in _SKIP_TOKEN_TYPES:
                continue
            tokens.append(tok.string)
        return "".join(tokens)
    except (tokenize.TokenError, IndentationError, UnicodeEncodeError):
        return "".join(stripped_eol.split())


def compute_line_hash(line: str) -> str:
    """Compute SHA-256 hex digest for a normalized source line."""
    normalized = normalize_line_for_hash(line)
    return hashlib.sha256(normalized.encode("utf-8", errors="replace")).hexdigest()


def build_line_fingerprints(lines: Sequence[str]) -> list[str]:
    """Compute ``<sha256>:<occurrence>`` primaryLocationLineHash for every line in a file."""
    counts: dict[str, int] = {}
    fingerprints: list[str] = []
    for line in lines:
        digest = compute_line_hash(line)
        occurrence = counts.get(digest, 0) + 1
        counts[digest] = occurrence
        fingerprints.append(f"{digest}:{occurrence}")
    return fingerprints


def sort_findings(findings: Sequence[Finding]) -> list[Finding]:
    """Sort findings deterministically: hard-fail first, then path/line/rule/fingerprint."""
    return sorted(
        findings,
        key=lambda f: (
            0 if f.tier == "hard-fail" else 1,
            f.file_path,
            f.start_line,
            f.end_line,
            f.rule_id,
            f.fingerprint,
        ),
    )
