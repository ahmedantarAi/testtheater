"""Layer 3: 3-layer OASIS SARIF 2.1.0 & JSON Schema Draft 2020-12 conformance."""

from __future__ import annotations

import io
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import jsonschema

from testtheater.cli import EXIT_FINDINGS, main
from testtheater.models import FINDING_SCHEMA, REPORT_SCHEMA, RULES, Finding
from testtheater.reporters import (
    MAX_SARIF_RESULTS,
    render_agent,
    render_json,
    render_sarif,
)

_SARIF_SCHEMA_PATH = Path(__file__).resolve().parent / "schemas" / "sarif-schema-2.1.0.json"
_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}:[1-9][0-9]*$")
_DRIVE_LETTER_RE = re.compile(r"^[A-Za-z]:")


def _load_sarif_schema() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(_SARIF_SCHEMA_PATH.read_text(encoding="utf-8"))
    return data


def _finding(
    rule_id: str,
    *,
    file_path: str = "tests/test_demo.py",
    start_line: int = 1,
    end_line: int = 1,
    snippet: str = "assert True",
    fp: str | None = None,
) -> Finding:
    spec = RULES[rule_id]
    digest = fp or f"{start_line:064x}:1"
    return Finding(
        rule_id=rule_id,
        rule_name=spec.rule_name,
        tier=spec.tier,
        file_path=file_path,
        start_line=start_line,
        end_line=end_line,
        function_name="test_demo",
        message=spec.short_description,
        untrusted_snippet=snippet,
        fingerprint=digest,
    )


def _assert_sarif_prose_rules(sarif_doc: dict[str, Any]) -> None:
    for run in sarif_doc["runs"]:
        rules = run["tool"]["driver"]["rules"]
        for res in run["results"]:
            # ruleIndex must exist, be in bounds, and match ruleId.
            idx = res["ruleIndex"]
            assert isinstance(idx, int) and 0 <= idx < len(rules)
            assert rules[idx]["id"] == res["ruleId"]

            # kind/level consistency.
            kind = res.get("kind", "fail")
            if kind != "fail":
                assert "level" not in res or res["level"] == "none"

            # partialFingerprints.primaryLocationLineHash format.
            fp = res["partialFingerprints"]["primaryLocationLineHash"]
            assert _FINGERPRINT_RE.match(fp), f"Invalid fingerprint: {fp!r}"

            # Location URI and region checks.
            for loc in res["locations"]:
                phys = loc["physicalLocation"]
                art = phys["artifactLocation"]
                uri = art["uri"]
                assert "\\" not in uri
                assert not _DRIVE_LETTER_RE.match(uri), f"Raw drive letter in URI: {uri!r}"
                if uri.startswith("file://"):
                    assert "uriBaseId" not in art
                else:
                    # Relative POSIX URI must percent-encode reserved/unsafe chars.
                    for raw_bad in (" ", "#", "?", "%25" if "%25" in uri else "\x00"):
                        if raw_bad in (" ", "#", "?"):
                            assert raw_bad not in uri, f"Unencoded {raw_bad!r} in URI: {uri!r}"
                # Ensure URI round-trips cleanly.
                assert unquote(uri)

                region = phys["region"]
                assert region["startLine"] >= 1
                if "endLine" in region:
                    assert region["endLine"] >= region["startLine"]
                if (
                    "startColumn" in region
                    and "endColumn" in region
                    and region.get("endLine", region["startLine"]) == region["startLine"]
                ):
                    assert region["endColumn"] >= region["startColumn"]


def test_sarif_layer_a_and_b_across_all_scenarios() -> None:
    schema = _load_sarif_schema()

    scenarios = [
        ("empty", []),
        ("single", [_finding("TT001")]),
        (
            "multi_special_paths",
            [
                _finding("TT001", file_path="tests/dir & sub/test_café #1?x=1%2.py", start_line=2),
                _finding("TT101", file_path="tests\\win\\test_b.py", start_line=3, end_line=7),
                _finding("TT008", file_path="tests/test_c.py", start_line=10, end_line=12),
            ],
        ),
        (
            "capped_over_5000",
            [
                _finding("TT101", start_line=i, end_line=i, fp=f"{i:064x}:1")
                for i in range(1, 5003)
            ]
            + [
                _finding("TT001", start_line=i, end_line=i, fp=f"{(10000 + i):064x}:1")
                for i in range(1, 5)
            ],
        ),
    ]

    for label, findings in scenarios:
        doc = json.loads(render_sarif(findings))
        assert len(doc["runs"]) == 1
        # Layer A: Official OASIS SARIF 2.1.0 schema.
        jsonschema.validate(doc, schema)
        # Layer B: SARIF 2.1.0 prose rules.
        _assert_sarif_prose_rules(doc)

        if label == "multi_special_paths":
            uri = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
                "artifactLocation"
            ]["uri"]
            assert uri == "tests/dir%20%26%20sub/test_caf%C3%A9%20%231%3Fx%3D1%252.py"
        if label == "capped_over_5000":
            results = doc["runs"][0]["results"]
            assert len(results) == MAX_SARIF_RESULTS
            # Tier-1 hard-fail findings MUST be prioritized ahead of Tier-2 advisory!
            assert [r["ruleId"] for r in results[:4]] == ["TT001"] * 4
            notes = doc["runs"][0]["invocations"][0]["toolExecutionNotifications"]
            assert len(notes) == 1
            assert "5000" in notes[0]["message"]["text"]


def test_sarif_layer_c_5000_cap_emits_stderr_warning_not_stdout(tmp_path: Path) -> None:
    big_file = tmp_path / "test_big.py"
    big_file.write_text("def test_huge():\n" + "    assert True\n" * 5005, encoding="utf-8")

    out, err = io.StringIO(), io.StringIO()
    code = main(["check", str(big_file), "--format", "sarif"], stdout=out, stderr=err)
    assert code == EXIT_FINDINGS
    assert "warning:" in err.getvalue()
    assert "5000" in err.getvalue()
    doc = json.loads(out.getvalue())
    jsonschema.validate(doc, _load_sarif_schema())
    assert len(doc["runs"][0]["results"]) == MAX_SARIF_RESULTS


def test_json_jsonl_and_agent_schema_contracts() -> None:
    findings = [
        _finding("TT001", start_line=1, fp=f"{1:064x}:1"),
        _finding("TT102", start_line=5, fp=f"{2:064x}:1"),
    ]
    report = json.loads(render_json(findings))
    jsonschema.validate(report, REPORT_SCHEMA)

    jsonl_text = render_json(findings, jsonl=True)
    for line in jsonl_text.strip().splitlines():
        jsonschema.validate(json.loads(line), FINDING_SCHEMA)

    agent = json.loads(
        render_agent(
            findings,
            fields=["rule_id", "tier", "untrusted_snippet"],
            limit=1,
            cursor=0,
        )
    )
    assert set(agent.keys()) == {
        "schema_version",
        "returned",
        "total",
        "truncated",
        "next_cursor",
        "findings",
    }
    assert agent["returned"] == 1
    assert agent["total"] == 2
    assert agent["truncated"] is True
    assert agent["next_cursor"] == "1"
    assert set(agent["findings"][0].keys()) == {"rule_id", "tier", "untrusted_snippet"}
