"""Reporters for text, JSON, JSONL, compact agent JSON, and OASIS SARIF 2.1.0."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from typing import Any
from urllib.parse import quote

from testtheater import SCHEMA_VERSION, __version__
from testtheater.models import (
    FINDING_FIELDS,
    RULES,
    Finding,
    serialize_jsonl,
    sort_findings,
)
from testtheater.sanitize import sanitize_snippet, sanitize_text

MAX_SARIF_RESULTS = 5000
DEFAULT_AGENT_LIMIT = 20
DEFAULT_AGENT_FIELDS: tuple[str, ...] = (
    "rule_id",
    "tier",
    "file_path",
    "start_line",
    "function_name",
    "message",
    "untrusted_snippet",
)


class ReporterError(ValueError):
    """Raised on invalid reporter options (such as unknown ``--fields`` entries)."""


def _sarif_level(tier: str) -> str:
    return "error" if tier == "hard-fail" else "warning"


_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:/")


def _to_sarif_uri(file_path: str) -> str:
    posix = file_path.replace("\\", "/")
    if _WINDOWS_DRIVE_RE.match(posix):
        return "file:///" + quote(posix, safe="/:-._~")
    if posix.startswith("/"):
        return "file://" + quote(posix, safe="/-._~")
    return quote(posix, safe="/-._~")


def render_text(findings: Sequence[Finding]) -> str:
    """Render concise human-readable findings report."""
    ordered = sort_findings(findings)
    if not ordered:
        return "No test theater findings detected.\n"

    lines: list[str] = []
    hard_fail_count = 0
    advisory_count = 0
    for f in ordered:
        if f.tier == "hard-fail":
            hard_fail_count += 1
        else:
            advisory_count += 1
        lines.append(
            f"{f.file_path}:{f.start_line}: {f.rule_id} [{f.tier}] "
            f"{f.rule_name} ({f.function_name}): {f.message}"
        )
    lines.append(
        f"Found {len(ordered)} finding(s): "
        f"{hard_fail_count} hard-fail, {advisory_count} advisory."
    )
    return "\n".join(lines) + "\n"


def render_json(findings: Sequence[Finding], *, jsonl: bool = False) -> str:
    """Render canonical JSON report envelope or newline-delimited JSONL records."""
    ordered = sort_findings(findings)
    if jsonl:
        return serialize_jsonl(ordered)
    payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "tool": "testtheater",
        "version": __version__,
        "total": len(ordered),
        "findings": [f.to_dict() for f in ordered],
    }
    return json.dumps(payload, indent=2, ensure_ascii=True) + "\n"


def parse_agent_fields(fields_arg: str | None) -> tuple[str, ...]:
    """Parse and validate comma-separated ``--fields`` values against ``Finding`` keys."""
    if fields_arg is None or not fields_arg.strip():
        return DEFAULT_AGENT_FIELDS
    selected = tuple(part.strip() for part in fields_arg.split(",") if part.strip())
    if not selected:
        raise ReporterError("--fields must contain at least one valid field name.")
    unknown = [field for field in selected if field not in FINDING_FIELDS]
    if unknown:
        valid = ", ".join(FINDING_FIELDS)
        raise ReporterError(
            f"Unknown field(s) in --fields: {', '.join(unknown)}. Valid fields: {valid}."
        )
    return selected


def render_agent(
    findings: Sequence[Finding],
    *,
    fields: Sequence[str] | None = None,
    limit: int = DEFAULT_AGENT_LIMIT,
    cursor: int = 0,
) -> str:
    """Render compact token-budgeted JSON for AI coding agents with sanitized snippets."""
    if limit <= 0:
        raise ReporterError("--limit must be a positive integer.")
    if cursor < 0:
        raise ReporterError("--cursor must be a non-negative integer.")

    selected_fields = tuple(fields) if fields is not None else DEFAULT_AGENT_FIELDS
    for field in selected_fields:
        if field not in FINDING_FIELDS:
            valid = ", ".join(FINDING_FIELDS)
            raise ReporterError(f"Unknown field {field!r}. Valid fields: {valid}.")

    ordered = sort_findings(findings)
    total = len(ordered)
    if cursor > 0 and cursor >= total:
        raise ReporterError(
            f"--cursor {cursor} is out of bounds for {total} total finding(s)."
        )
    window = ordered[cursor : cursor + limit]
    returned = len(window)
    next_offset = cursor + returned
    truncated = next_offset < total

    projected: list[dict[str, Any]] = []
    for f in window:
        raw = f.to_dict()
        raw["message"] = sanitize_text(str(raw["message"]))
        raw["function_name"] = sanitize_text(str(raw["function_name"]))
        raw["untrusted_snippet"] = sanitize_snippet(str(raw["untrusted_snippet"]))
        projected.append({key: raw[key] for key in selected_fields})

    payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "returned": returned,
        "total": total,
        "truncated": truncated,
        "next_cursor": str(next_offset) if truncated else None,
        "findings": projected,
    }
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=True) + "\n"


def render_sarif(findings: Sequence[Finding]) -> str:
    """Render OASIS SARIF 2.1.0 with deterministic sorting and a 5,000-result cap."""
    ordered = sort_findings(findings)
    total = len(ordered)
    capped = ordered[:MAX_SARIF_RESULTS]

    sorted_rule_ids = sorted(RULES)
    rule_index_by_id = {rule_id: idx for idx, rule_id in enumerate(sorted_rule_ids)}

    rules_list: list[dict[str, Any]] = []
    for rule_id in sorted_rule_ids:
        spec = RULES[rule_id]
        rules_list.append(
            {
                "id": spec.rule_id,
                "name": spec.rule_name,
                "shortDescription": {"text": spec.short_description},
                "help": {"text": spec.help_text},
                "defaultConfiguration": {"level": _sarif_level(spec.tier)},
                "properties": {"tags": ["testing", "test-theater", spec.tier]},
            }
        )

    results: list[dict[str, Any]] = []
    for f in capped:
        if f.rule_id not in RULES:
            raise ReporterError(f"Unregistered rule_id {f.rule_id!r} cannot be emitted to SARIF.")
        safe_snippet = sanitize_snippet(f.untrusted_snippet)
        safe_message = sanitize_text(f.message)
        safe_func = sanitize_text(f.function_name)
        uri = _to_sarif_uri(f.file_path)
        start_line = max(1, f.start_line)
        end_line = max(start_line, f.end_line)
        results.append(
            {
                "ruleId": f.rule_id,
                "ruleIndex": rule_index_by_id[f.rule_id],
                "level": _sarif_level(f.tier),
                "message": {"text": safe_message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {
                                "startLine": start_line,
                                "endLine": end_line,
                                "snippet": {"text": safe_snippet},
                            },
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": f.fingerprint,
                },
                "properties": {
                    "untrusted_snippet": safe_snippet,
                    "function_name": safe_func,
                    "tier": f.tier,
                },
            }
        )

    notifications: list[dict[str, Any]] = []
    if total > MAX_SARIF_RESULTS:
        notifications.append(
            {
                "level": "warning",
                "message": {
                    "text": (
                        f"SARIF output capped at {MAX_SARIF_RESULTS} results "
                        f"(total findings: {total}; {total - MAX_SARIF_RESULTS} omitted)."
                    )
                },
            }
        )

    sarif_doc: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "testtheater",
                        "version": __version__,
                        "rules": rules_list,
                    }
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "toolExecutionNotifications": notifications,
                    }
                ],
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2, ensure_ascii=True) + "\n"
