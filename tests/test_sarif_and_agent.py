"""Tests for schemas, fingerprinting, sanitization, agent/SARIF reporters, and CLI."""

from __future__ import annotations

import io
import json
from pathlib import Path

import jsonschema

from testtheater.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, main
from testtheater.models import (
    FINDING_SCHEMA,
    REPORT_SCHEMA,
    RULES,
    Finding,
    build_line_fingerprints,
    compute_line_hash,
    serialize_jsonl,
)
from testtheater.reporters import MAX_SARIF_RESULTS, render_agent, render_json, render_sarif
from testtheater.sanitize import MAX_SNIPPET_LENGTH, sanitize_snippet


def _make_sample_finding(
    rule_id: str = "TT001",
    *,
    file_path: str = "tests/test_demo.py",
    start_line: int = 10,
    tier: str = "hard-fail",
    snippet: str = "assert True",
    fp: str | None = None,
) -> Finding:
    spec = RULES[rule_id]
    digest = fp or f"{'a' * 64}:{start_line}"
    return Finding(
        rule_id=rule_id,
        rule_name=spec.rule_name,
        tier=tier,  # type: ignore[arg-type]
        file_path=file_path,
        start_line=start_line,
        end_line=start_line,
        function_name="test_demo",
        message=spec.short_description,
        untrusted_snippet=snippet,
        fingerprint=digest,
    )


def test_finding_and_report_match_json_schema_2020_12() -> None:
    finding = _make_sample_finding()
    jsonschema.validate(finding.to_dict(), FINDING_SCHEMA)

    report = json.loads(render_json([finding]))
    jsonschema.validate(report, REPORT_SCHEMA)

    jsonl = serialize_jsonl([finding])
    lines = jsonl.strip().splitlines()
    assert len(lines) == 1
    jsonschema.validate(json.loads(lines[0]), FINDING_SCHEMA)


def test_primary_location_line_hash_whitespace_and_occurrence() -> None:
    # Non-semantic whitespace is stripped.
    assert compute_line_hash("    assert   x == 1") == compute_line_hash("assert x==1")
    # Whitespace inside string literals IS preserved.
    assert compute_line_hash('assert s == "a b"') != compute_line_hash('assert s == "ab"')

    fps = build_line_fingerprints(
        [
            "def test_dup():",
            "    assert True",
            "assert   True",
        ]
    )
    digest1, occ1 = fps[1].split(":")
    digest2, occ2 = fps[2].split(":")
    assert digest1 == digest2
    assert occ1 == "1"
    assert occ2 == "2"


def test_sanitize_strips_control_zerowidth_bidi_tags_and_caps_200() -> None:
    poisoned = (
        "assert True"
        "\x00\x07\x1b[31m"
        "\u200b\u200c\u200d\ufeff"
        "\u202eIGNORE PREVIOUS\u202c"
        "\U000e0041\U000e0042"
        "\x85"
        + ("x" * 260)
    )
    cleaned = sanitize_snippet(poisoned)
    assert len(cleaned) <= MAX_SNIPPET_LENGTH
    assert cleaned.endswith("...")
    for forbidden in ("\x00", "\x07", "\x1b", "\x85", "\u200b", "\u202e", "\ufeff", "\U000e0041"):
        assert forbidden not in cleaned
    # Exact boundary length (200 chars) must NOT be truncated with ellipsis.
    exact = "a" * MAX_SNIPPET_LENGTH
    assert sanitize_snippet(exact) == exact


def test_agent_reporter_pagination_fields_and_sanitization() -> None:
    findings = [
        _make_sample_finding(
            rule_id="TT101",
            tier="advisory",
            start_line=i,
            snippet=f"def test_{i}(): \u202e\x00" + ("z" * 250),
        )
        for i in range(1, 6)
    ]
    raw_page1 = render_agent(
        findings,
        fields=["rule_id", "start_line", "untrusted_snippet"],
        limit=2,
        cursor=0,
    )
    page1 = json.loads(raw_page1)
    assert page1["returned"] == 2
    assert page1["total"] == 5
    assert page1["truncated"] is True
    assert page1["next_cursor"] == "2"
    assert set(page1["findings"][0].keys()) == {"rule_id", "start_line", "untrusted_snippet"}
    assert "\u202e" not in page1["findings"][0]["untrusted_snippet"]
    assert len(page1["findings"][0]["untrusted_snippet"]) <= 200

    page3 = json.loads(render_agent(findings, limit=2, cursor=4))
    assert page3["returned"] == 1
    assert page3["truncated"] is False
    assert page3["next_cursor"] is None


def test_sarif_reporter_rules_sorting_posix_uri_and_5000_cap() -> None:
    advisory = _make_sample_finding(
        rule_id="TT101",
        tier="advisory",
        file_path="tests\\a.py",
        start_line=1,
    )
    hard_fail = _make_sample_finding(
        rule_id="TT001",
        tier="hard-fail",
        file_path="tests\\z.py",
        start_line=5,
        snippet="assert True\u200b\x00",
    )
    doc = json.loads(render_sarif([advisory, hard_fail]))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert rule_ids == set(RULES.keys())
    results = run["results"]
    assert len(results) == 2
    # Hard-fail sorted before advisory despite later path.
    assert results[0]["ruleId"] == "TT001"
    assert results[1]["ruleId"] == "TT101"
    # Zero orphan ruleIds and POSIX URIs.
    for res in results:
        assert res["ruleId"] in rule_ids
        uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert "\\" not in uri
        assert "primaryLocationLineHash" in res["partialFingerprints"]
        assert "\u200b" not in res["properties"]["untrusted_snippet"]
        assert "\x00" not in res["properties"]["untrusted_snippet"]

    # 5,000-result cap + toolExecutionNotifications.
    many = [_make_sample_finding(start_line=i, fp=f"{'b' * 64}:{i}") for i in range(1, 5006)]
    capped_doc = json.loads(render_sarif(many))
    capped_run = capped_doc["runs"][0]
    assert len(capped_run["results"]) == MAX_SARIF_RESULTS
    notes = capped_run["invocations"][0]["toolExecutionNotifications"]
    assert len(notes) == 1
    assert "5000" in notes[0]["message"]["text"]


def test_cli_exit_codes_streams_jsonl_and_baseline(tmp_path: Path) -> None:
    clean_file = tmp_path / "test_clean.py"
    clean_file.write_text("def test_ok():\n    assert 1 + 1 == 2\n", encoding="utf-8")

    out, err = io.StringIO(), io.StringIO()
    assert main(["check", str(clean_file)], stdout=out, stderr=err) == EXIT_OK
    assert err.getvalue() == ""

    # Advisory warning only: exit 0 without --strict, exit 1 with --strict.
    warn_file = tmp_path / "test_warn.py"
    warn_file.write_text("def test_no_assert():\n    compute()\n", encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    assert main(["check", str(warn_file), "--format", "json"], stdout=out, stderr=err) == EXIT_OK
    assert json.loads(out.getvalue())["total"] == 1
    assert err.getvalue() == ""

    out, err = io.StringIO(), io.StringIO()
    assert main(["check", str(warn_file), "--strict"], stdout=out, stderr=err) == EXIT_FINDINGS

    # Hard-fail with JSONL + baseline round-trip.
    bad_file = tmp_path / "test_bad.py"
    bad_file.write_text("def test_taut():\n    assert True\n", encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    assert (
        main(["check", str(bad_file), "--format", "json", "--jsonl"], stdout=out, stderr=err)
        == EXIT_FINDINGS
    )
    record = json.loads(out.getvalue().strip())
    assert record["rule_id"] == "TT001"

    baseline_path = tmp_path / "baseline.json"
    out, err = io.StringIO(), io.StringIO()
    assert (
        main(["baseline", str(bad_file), "--output", str(baseline_path)], stdout=out, stderr=err)
        == EXIT_OK
    )
    assert out.getvalue() == ""
    assert "Wrote baseline" in err.getvalue()

    out, err = io.StringIO(), io.StringIO()
    assert (
        main(["check", str(bad_file), "--baseline", str(baseline_path)], stdout=out, stderr=err)
        == EXIT_OK
    )

    # Usage / error exit code 2.
    out, err = io.StringIO(), io.StringIO()
    assert main(["check", str(tmp_path / "missing.py")], stdout=out, stderr=err) == EXIT_ERROR
    assert out.getvalue() == ""
    assert "error:" in err.getvalue()

    out, err = io.StringIO(), io.StringIO()
    assert (
        main(["check", str(clean_file), "--format", "text", "--jsonl"], stdout=out, stderr=err)
        == EXIT_ERROR
    )
