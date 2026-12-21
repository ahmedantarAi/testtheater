"""Layer 6: Git diff, baseline, special-character, and Windows path torture tests."""

from __future__ import annotations

import io
import json
import subprocess
from pathlib import Path

from testtheater.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, main


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
        shell=False,
    )


def _init_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Audit Bot")
    _git(repo, "config", "user.email", "audit@example.com")
    _git(repo, "config", "core.autocrlf", "false")


def test_special_chars_path_in_diff_and_sarif(tmp_path: Path) -> None:
    repo = tmp_path / "repo & space"
    _init_repo(repo)
    sub = repo / "tests" / "dir & sub"
    sub.mkdir(parents=True)
    target = sub / "test_café #1 (v2)%20.py"
    target.write_text("def test_ok():\n    assert 1 == 2\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")

    target.write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "introduce cheat")

    out, err = io.StringIO(), io.StringIO()
    code = main(
        ["check", str(repo), "--diff", "HEAD~1...HEAD", "--format", "sarif"],
        stdout=out,
        stderr=err,
    )
    assert code == EXIT_FINDINGS
    assert err.getvalue() == ""
    sarif = json.loads(out.getvalue())
    results = sarif["runs"][0]["results"]
    assert len(results) == 1
    uri = results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert "\\" not in uri
    assert " " not in uri
    assert "#" not in uri
    assert "caf%C3%A9" in uri


def test_crlf_and_lf_fingerprint_and_baseline_stability(tmp_path: Path) -> None:
    repo = tmp_path / "eol"
    tests_dir = repo / "tests"
    tests_dir.mkdir(parents=True)
    target = tests_dir / "test_eol.py"

    crlf_src = "def test_a():\r\n    assert True\r\n"
    lf_src = "def test_a():\n    assert True\n"
    target.write_bytes(crlf_src.encode("utf-8"))

    baseline_path = tmp_path / "baseline.json"
    out, err = io.StringIO(), io.StringIO()
    assert (
        main(["baseline", str(target), "--output", str(baseline_path)], stdout=out, stderr=err)
        == EXIT_OK
    )

    # Switch to LF and verify baseline still suppresses the exact finding.
    target.write_bytes(lf_src.encode("utf-8"))
    out, err = io.StringIO(), io.StringIO()
    assert (
        main(
            ["check", str(target), "--baseline", str(baseline_path), "--format", "json"],
            stdout=out,
            stderr=err,
        )
        == EXIT_OK
    )
    assert json.loads(out.getvalue())["total"] == 0

    # Add a second finding on a new line -> ONLY the new finding is reported.
    target.write_bytes((lf_src + "\ndef test_b():\n    pass\n").encode("utf-8"))
    out, err = io.StringIO(), io.StringIO()
    assert (
        main(
            ["check", str(target), "--baseline", str(baseline_path), "--format", "json"],
            stdout=out,
            stderr=err,
        )
        == EXIT_FINDINGS
    )
    report = json.loads(out.getvalue())
    assert report["total"] == 1
    assert report["findings"][0]["rule_id"] == "TT007"
    assert report["findings"][0]["function_name"] == "test_b"

    # Stale baseline entry is harmless; missing/corrupt baselines exit 2.
    stale_baseline = tmp_path / "stale.json"
    stale_baseline.write_text(
        json.dumps({"fingerprints": ["0" * 64 + ":1"]}),
        encoding="utf-8",
    )
    out, err = io.StringIO(), io.StringIO()
    assert (
        main(["check", str(target), "--baseline", str(stale_baseline)], stdout=out, stderr=err)
        == EXIT_FINDINGS
    )

    corrupt_baseline = tmp_path / "corrupt.json"
    corrupt_baseline.write_text("{not-json", encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    assert (
        main(["check", str(target), "--baseline", str(corrupt_baseline)], stdout=out, stderr=err)
        == EXIT_ERROR
    )
    out, err = io.StringIO(), io.StringIO()
    assert (
        main(
            ["check", str(target), "--baseline", str(tmp_path / "nope.json")],
            stdout=out,
            stderr=err,
        )
        == EXIT_ERROR
    )


def test_git_deleted_binary_empty_diff_and_relative_subdir_cwd(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    repo = tmp_path / "repo"
    _init_repo(repo)
    tests_dir = repo / "tests"
    tests_dir.mkdir()
    keep = tests_dir / "test_keep.py"
    deleted = tests_dir / "test_deleted.py"
    keep.write_text("def test_k():\n    assert 1 == 2\n", encoding="utf-8")
    deleted.write_text("def test_d():\n    assert True\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "c1")

    # Delete test file + commit binary file.
    deleted.unlink()
    (tests_dir / "blob.bin").write_bytes(b"\x00\x01\x02\xff")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "delete test and add binary")

    # Empty diff wrt test files must exit 0 with valid JSON/SARIF/agent.
    for fmt in ("json", "sarif", "agent"):
        out, err = io.StringIO(), io.StringIO()
        code = main(
            ["check", str(repo), "--diff", "HEAD~1...HEAD", "--format", fmt],
            stdout=out,
            stderr=err,
        )
        assert code == EXIT_OK
        assert err.getvalue() == ""
        parsed = json.loads(out.getvalue())
        assert isinstance(parsed, dict)

    # Running from a nested subdirectory with relative paths works identically.
    sub = repo / "sub"
    sub.mkdir()
    monkeypatch.chdir(sub)
    out, err = io.StringIO(), io.StringIO()
    assert main(["check", "../tests", "--format", "json"], stdout=out, stderr=err) == EXIT_OK
    assert json.loads(out.getvalue())["total"] == 0

    # Untracked file must not appear in committed diff HEAD~1...HEAD.
    (tests_dir / "test_untracked.py").write_text("def test_u():\n    assert True\n")
    out, err = io.StringIO(), io.StringIO()
    assert (
        main(["check", "..", "--diff", "HEAD~1...HEAD", "--format", "json"], stdout=out, stderr=err)
        == EXIT_OK
    )
    assert json.loads(out.getvalue())["total"] == 0


def test_diff_line10_vs_line40_decorator_scoping(tmp_path: Path) -> None:
    repo = tmp_path / "long_fn"
    _init_repo(repo)
    tests_dir = repo / "tests"
    tests_dir.mkdir()
    target = tests_dir / "test_long.py"
    filler = "".join(f"    v{i} = {i}\n" for i in range(1, 35))
    body_v1 = (
        "import pytest\n\n"
        "@pytest.mark.xfail\n"
        "def test_big():\n"
        + filler
        + "    assert v1 == 2\n"
    )
    target.write_text(body_v1, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "c1")

    # Modify only line 10 (inside filler), leaving pre-existing @pytest.mark.xfail on line 3.
    body_v2 = body_v1.replace("    v6 = 6\n", "    v6 = 60\n")
    target.write_text(body_v2, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "c2")

    out, err = io.StringIO(), io.StringIO()
    code = main(
        ["check", str(repo), "--diff", "HEAD~1...HEAD", "--format", "json"],
        stdout=out,
        stderr=err,
    )
    assert code == EXIT_OK
    assert json.loads(out.getvalue())["total"] == 0

    # Now modify line 39 (near bottom) to introduce TT001.
    body_v3 = body_v2.replace("    assert v1 == 2\n", "    assert True\n")
    target.write_text(body_v3, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "c3")

    out, err = io.StringIO(), io.StringIO()
    code = main(
        ["check", str(repo), "--diff", "HEAD~1...HEAD", "--format", "json"],
        stdout=out,
        stderr=err,
    )
    assert code == EXIT_FINDINGS
    report = json.loads(out.getvalue())
    assert [f["rule_id"] for f in report["findings"]] == ["TT001"]


def test_shallow_clone_sarif_stdout_stays_valid_json(tmp_path: Path) -> None:
    origin = tmp_path / "origin"
    _init_repo(origin)
    tests_dir = origin / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_s.py").write_text("def test_a():\n    assert 1 == 2\n", encoding="utf-8")
    _git(origin, "add", ".")
    _git(origin, "commit", "-m", "c1")
    (tests_dir / "test_s.py").write_text("def test_a():\n    assert 1 == 3\n", encoding="utf-8")
    _git(origin, "add", ".")
    _git(origin, "commit", "-m", "c2")

    shallow = tmp_path / "shallow"
    subprocess.run(
        ["git", "clone", "--depth", "1", origin.as_uri(), str(shallow)],
        check=True,
        capture_output=True,
        text=True,
        shell=False,
    )
    out, err = io.StringIO(), io.StringIO()
    code = main(
        ["check", str(shallow), "--diff", "HEAD...HEAD", "--format", "sarif"],
        stdout=out,
        stderr=err,
    )
    assert code == EXIT_OK
    assert "shallow git repository" in err.getvalue().lower()
    sarif = json.loads(out.getvalue())
    assert sarif["version"] == "2.1.0"
