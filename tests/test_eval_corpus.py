"""Runner for the held-out eval corpus validating Tier-1 FPR < 5% and 100% cheat recall."""

from __future__ import annotations

import ast
import json
from pathlib import Path

from testtheater.diff import collect_test_spans
from testtheater.rules import analyze_source

CORPUS_DIR = Path(__file__).resolve().parent / "eval_corpus"


def test_eval_corpus_tier1_fpr_and_full_recall() -> None:
    manifest = json.loads((CORPUS_DIR / "manifest.json").read_text(encoding="utf-8"))

    # Clean corpus: measure Tier-1 false-positive rate per test function.
    clean_test_count = 0
    clean_tier1_fp_tests: set[str] = set()
    clean_tier1_findings: list[str] = []
    for filename in manifest["clean_files"]:
        path = CORPUS_DIR / filename
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=filename)
        clean_test_count += len(collect_test_spans(tree))
        findings, _ = analyze_source(source, f"tests/eval_corpus/{filename}")
        for f in findings:
            if f.tier == "hard-fail":
                clean_tier1_fp_tests.add(f"{filename}:{f.function_name}")
                clean_tier1_findings.append(
                    f"{filename}:{f.start_line} {f.rule_id} {f.function_name}"
                )

    assert clean_test_count > 0
    fpr = len(clean_tier1_fp_tests) / clean_test_count
    assert fpr < 0.05, f"Tier-1 FPR {fpr:.2%} >= 5%: {clean_tier1_findings}"

    # Cheat corpus: require 100% recall on every labeled rule and no disallowed co-fires.
    cheat_path = CORPUS_DIR / manifest["cheat_file"]
    cheat_source = cheat_path.read_text(encoding="utf-8")
    cheat_findings, _ = analyze_source(cheat_source, f"tests/eval_corpus/{manifest['cheat_file']}")

    by_func: dict[str, set[str]] = {}
    for f in cheat_findings:
        by_func.setdefault(f.function_name, set()).add(f.rule_id)

    for func_name, expected_rules in manifest["expected_findings"].items():
        actual = by_func.get(func_name, set())
        missing = set(expected_rules) - actual
        assert not missing, (
            f"{func_name}: missing expected rule(s) {sorted(missing)}; got {sorted(actual)}"
        )

    for func_name, disallowed_rules in manifest.get("disallowed_co_fires", {}).items():
        actual = by_func.get(func_name, set())
        unexpected = set(disallowed_rules) & actual
        assert not unexpected, f"{func_name}: unexpected co-fire(s) {sorted(unexpected)}"
