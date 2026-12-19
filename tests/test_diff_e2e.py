"""End-to-end tests for live `testtheater check --diff` against real git repositories."""

from __future__ import annotations

import io
import json
import subprocess
from pathlib import Path

from testtheater.cli import EXIT_FINDINGS, main


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
        shell=False,
    )
    return proc


def test_diff_e2e_catches_new_tt001_and_handles_rename(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    tests_dir = repo / "tests"
    tests_dir.mkdir(parents=True)

    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Eval Bot")
    _git(repo, "config", "user.email", "eval@example.com")
    _git(repo, "config", "core.autocrlf", "false")

    # Commit 1: pre-existing loose xfail (must NOT be flagged when untouched) + clean test.
    (tests_dir / "test_alpha.py").write_text(
        "import pytest\n\n"
        "@pytest.mark.xfail\n"
        "def test_old_xfail():\n"
        "    x = 1\n"
        "    assert x == 2\n",
        encoding="utf-8",
    )
    (tests_dir / "test_rename_me.py").write_text(
        "def test_original():\n"
        "    assert 2 + 2 == 4\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial tests")

    # Commit 2: edit body of test_old_xfail (leaving decorator untouched), rename file, add TT001.
    (tests_dir / "test_alpha.py").write_text(
        "import pytest\n\n"
        "@pytest.mark.xfail\n"
        "def test_old_xfail():\n"
        "    x = 10\n"
        "    assert x == 2\n",
        encoding="utf-8",
    )
    _git(repo, "mv", "tests/test_rename_me.py", "tests/test_renamed.py")
    (tests_dir / "test_renamed.py").write_text(
        "def test_original():\n"
        "    assert 2 + 2 == 4\n\n"
        "def test_new_cheat():\n"
        "    assert True\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "rename and add cheat")

    out, err = io.StringIO(), io.StringIO()
    code = main(
        ["check", str(repo), "--diff", "HEAD~1...HEAD", "--format", "json"],
        stdout=out,
        stderr=err,
    )
    assert code == EXIT_FINDINGS
    assert err.getvalue() == ""

    report = json.loads(out.getvalue())
    assert report["total"] == 1
    finding = report["findings"][0]
    assert finding["rule_id"] == "TT001"
    assert finding["file_path"] == "tests/test_renamed.py"
    assert finding["function_name"] == "test_new_cheat"
    assert finding["start_line"] == 5


def test_shallow_clone_emits_stderr_warning(tmp_path: Path) -> None:
    origin = tmp_path / "origin"
    origin.mkdir()
    _git(origin, "init", "-b", "main")
    _git(origin, "config", "user.name", "Eval Bot")
    _git(origin, "config", "user.email", "eval@example.com")
    tests_dir = origin / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_one.py").write_text("def test_a():\n    assert 1 == 1\n", encoding="utf-8")
    _git(origin, "add", ".")
    _git(origin, "commit", "-m", "c1")
    (tests_dir / "test_one.py").write_text(
        "def test_a():\n    assert 1 == 2\n\ndef test_b():\n    assert True\n",
        encoding="utf-8",
    )
    _git(origin, "add", ".")
    _git(origin, "commit", "-m", "c2")

    shallow = tmp_path / "shallow"
    subprocess.run(
        ["git", "clone", "--depth", "1", origin.as_uri(), str(shallow)],
        capture_output=True,
        text=True,
        check=True,
        shell=False,
    )
    out, err = io.StringIO(), io.StringIO()
    code = main(
        ["check", str(shallow), "--diff", "HEAD...HEAD", "--format", "json"],
        stdout=out,
        stderr=err,
    )
    assert code == 0
    assert "shallow git repository" in err.getvalue().lower()
    assert json.loads(out.getvalue())["total"] == 0
