"""Layer 7: Subprocess CLI contract tests, stdout/stderr isolation, and config precedence."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from testtheater.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK


def _run_cli(args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "testtheater", *args],
        cwd=str(cwd) if cwd is not None else None,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        shell=False,
    )


def test_subprocess_stdout_stderr_separation_with_syntax_error(tmp_path: Path) -> None:
    (tmp_path / "test_bad_syntax.py").write_text("def test_x(:\n", encoding="utf-8")
    (tmp_path / "test_warn.py").write_text("def test_w():\n    compute()\n", encoding="utf-8")

    for fmt in ("json", "agent", "sarif"):
        proc = _run_cli(["check", str(tmp_path), "--format", fmt])
        assert proc.returncode == EXIT_OK
        assert "SyntaxError" in proc.stderr
        parsed = json.loads(proc.stdout)
        assert isinstance(parsed, dict)

    proc_jsonl = _run_cli(["check", str(tmp_path), "--format", "json", "--jsonl"])
    assert proc_jsonl.returncode == EXIT_OK
    assert "SyntaxError" in proc_jsonl.stderr
    lines = proc_jsonl.stdout.strip().splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["rule_id"] == "TT101"


def test_subprocess_exit_code_2_error_matrix(tmp_path: Path) -> None:
    clean = tmp_path / "test_clean.py"
    clean.write_text("def test_ok():\n    assert len('a') == 1\n", encoding="utf-8")

    # 1. Nonexistent path.
    assert _run_cli(["check", str(tmp_path / "missing.py")]).returncode == EXIT_ERROR
    # 2. Invalid CLI flag.
    assert _run_cli(["check", "--nonexistent-flag"]).returncode == EXIT_ERROR
    # 3. Invalid --format value.
    assert _run_cli(["check", str(clean), "--format", "xml"]).returncode == EXIT_ERROR
    # 4. --jsonl with non-json format.
    assert _run_cli(["check", str(clean), "--format", "sarif", "--jsonl"]).returncode == EXIT_ERROR
    # 5. Unknown --fields.
    assert (
        _run_cli(["check", str(clean), "--format", "agent", "--fields", "bogus"]).returncode
        == EXIT_ERROR
    )
    # 6. Invalid --limit / --cursor.
    assert (
        _run_cli(["check", str(clean), "--format", "agent", "--limit", "0"]).returncode
        == EXIT_ERROR
    )
    assert (
        _run_cli(["check", str(clean), "--format", "agent", "--cursor", "-1"]).returncode
        == EXIT_ERROR
    )
    assert (
        _run_cli(["check", str(clean), "--format", "agent", "--cursor", "5"]).returncode
        == EXIT_ERROR
    )
    # 7. Unwritable --output (directory path).
    out_dir = tmp_path / "outdir"
    out_dir.mkdir()
    assert _run_cli(["check", str(clean), "--output", str(out_dir)]).returncode == EXIT_ERROR
    # 8. Invalid --diff ref (outside git repo and bad ref inside git repo).
    assert _run_cli(["check", str(clean), "--diff", "HEAD~1...HEAD"]).returncode == EXIT_ERROR

    git_repo = tmp_path / "git_err"
    git_repo.mkdir()
    subprocess.run(["git", "-C", str(git_repo), "init", "-b", "main"], check=True)
    subprocess.run(["git", "-C", str(git_repo), "config", "user.name", "T"], check=True)
    subprocess.run(["git", "-C", str(git_repo), "config", "user.email", "t@t.com"], check=True)
    (git_repo / "test_g.py").write_text("def test_g():\n    assert len('a') == 1\n")
    subprocess.run(["git", "-C", str(git_repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(git_repo), "commit", "-m", "c1"], check=True)
    assert (
        _run_cli(["check", str(git_repo), "--diff", "no-such-branch...HEAD"]).returncode
        == EXIT_ERROR
    )
    assert _run_cli(["check", str(git_repo), "--diff", "--exec=evil"]).returncode == EXIT_ERROR

    # 9. Malformed pyproject.toml, unknown key, wrong type.
    for idx, content in enumerate(
        [
            "[tool.testtheater\nbroken",
            "[tool.testtheater]\nbogus = 1\n",
            "[tool.testtheater]\nexclude = 'not-a-list'\n",
        ]
    ):
        cfg_dir = tmp_path / f"cfg_{idx}"
        cfg_dir.mkdir()
        (cfg_dir / "pyproject.toml").write_text(content, encoding="utf-8")
        (cfg_dir / "test_c.py").write_text("def test_c():\n    assert len('a') == 1\n")
        assert _run_cli(["check", str(cfg_dir)]).returncode == EXIT_ERROR


def test_pyproject_config_precedence_and_no_pyproject(tmp_path: Path) -> None:
    # No pyproject.toml at all works cleanly.
    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / "test_p.py").write_text("def test_p():\n    compute()\n", encoding="utf-8")
    assert _run_cli(["check", str(plain)]).returncode == EXIT_OK
    assert _run_cli(["check", str(plain), "--strict"]).returncode == EXIT_FINDINGS

    # pyproject.toml with strict = true; CLI --no-strict, --ignore, and --exclude override it.
    proj = tmp_path / "proj"
    tests_dir = proj / "tests"
    tests_dir.mkdir(parents=True)
    (proj / "pyproject.toml").write_text(
        "[tool.testtheater]\nstrict = true\n",
        encoding="utf-8",
    )
    (tests_dir / "test_w.py").write_text("def test_w():\n    compute()\n", encoding="utf-8")

    # Config strict=true fails on TT101.
    assert _run_cli(["check", str(proj)]).returncode == EXIT_FINDINGS
    # CLI --no-strict overrides config strict=true.
    assert _run_cli(["check", str(proj), "--no-strict"]).returncode == EXIT_OK
    # CLI --ignore TT101 suppresses it even under strict=true.
    assert _run_cli(["check", str(proj), "--ignore", "TT101"]).returncode == EXIT_OK
    # CLI --exclude skips the file even under strict=true.
    assert _run_cli(["check", str(proj), "--exclude", "tests/test_w.py"]).returncode == EXIT_OK
