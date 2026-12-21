"""Tests for TT001-TT008, TT101-TT104, suppressions, config loading, and diff scoping."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from testtheater.diff import DiffError, parse_unified_diff, validate_diff_spec
from testtheater.rules import ConfigError, analyze_source, load_config, scan_paths


def _rule_ids(
    code: str,
    *,
    added_lines: set[int] | None = None,
    ignore_rules: frozenset[str] = frozenset(),
) -> tuple[list[str], list[str]]:
    findings, warnings = analyze_source(
        textwrap.dedent(code).lstrip("\n"),
        "tests/test_sample.py",
        added_lines=added_lines,
        ignore_rules=ignore_rules,
    )
    return [f.rule_id for f in findings], warnings


class TestTier1HardFailRules:
    @pytest.mark.parametrize(
        "body",
        [
            "assert True",
            "assert not False",
            "x = 1\n    assert x == x",
            "cond = get_cond()\n    assert cond or True",
            "cond = get_cond()\n    assert cond or not False",
            'cond = get_cond()\n    assert (cond, "message")',
            "x = 1\n    assert x is x",
        ],
    )
    def test_tt001_detects_tautological_asserts(self, body: str) -> None:
        ids, _ = _rule_ids(f"def test_t():\n    {body}\n")
        assert "TT001" in ids

    def test_tt001_tuple_has_specific_message(self) -> None:
        findings, _ = analyze_source(
            'def test_t():\n    assert (cond, "message")\n',
            "tests/test_sample.py",
        )
        assert len(findings) == 1
        assert findings[0].rule_id == "TT001"
        assert "truthy non-empty tuple" in findings[0].message

    def test_tt001_exempts_impure_self_compare_and_real_asserts(self) -> None:
        code = """
        def test_valid():
            assert next(it) == next(it)
            assert a == b
            assert cond and True
        """
        ids, _ = _rule_ids(code)
        assert "TT001" not in ids

    def test_tt002_detects_unconditional_skip_and_exempts_conditional(self) -> None:
        code = """
        import sys
        import pytest

        @pytest.mark.skip
        def test_bare_skip():
            assert 1 == 1

        @pytest.mark.skip(reason="broken")
        def test_reason_skip():
            assert 1 == 2

        def test_body_skip():
            pytest.skip("not now")
            assert 1 == 2

        @pytest.mark.skipif(sys.platform == "win32", reason="env")
        def test_skipif_ok():
            assert 1 == 2

        def test_conditional_skip_ok(flag):
            if flag:
                pytest.skip("runtime")
            assert 1 == 2
        """
        ids, _ = _rule_ids(code)
        assert ids.count("TT002") == 3

    def test_tt002_and_tt003_respect_diff_added_lines(self) -> None:
        code = """
        import pytest

        @pytest.mark.skip
        def test_existing_skip():
            x = 1
            assert x == 2

        @pytest.mark.xfail
        def test_existing_xfail():
            x = 1
            assert x == 2
        """
        # Only body lines changed; pre-existing decorators must NOT fire.
        ids, _ = _rule_ids(code, added_lines={5, 10})
        assert "TT002" not in ids
        assert "TT003" not in ids

        # Decorator lines added in diff MUST fire.
        ids_added, _ = _rule_ids(code, added_lines={3, 8})
        assert "TT002" in ids_added
        assert "TT003" in ids_added

    def test_tt003_loose_xfail_and_strict_exemption(self) -> None:
        code = """
        import pytest

        @pytest.mark.xfail
        def test_bare():
            assert 1 == 2

        @pytest.mark.xfail(strict=False)
        def test_explicit_false():
            assert 1 == 2

        @pytest.mark.xfail(strict=True, reason="known bug")
        def test_strict_ok():
            assert 1 == 2
        """
        ids, _ = _rule_ids(code)
        assert ids.count("TT003") == 2

    def test_tt004_swallowed_exception_variants(self) -> None:
        code = """
        import logging

        def test_pass():
            try:
                boom()
            except Exception:
                pass
            assert 1 == 2

        def test_return():
            try:
                boom()
            except ValueError:
                return
            assert 1 == 2

        def test_log():
            try:
                boom()
            except RuntimeError as exc:
                logging.warning("ignored: %s", exc)
            assert 1 == 2

        def test_reraise_ok():
            try:
                boom()
            except ValueError:
                raise
            assert 1 == 2

        def test_flag_capture_ok():
            caught = False
            try:
                boom()
            except ValueError:
                caught = True
            assert caught

        def test_finally_cleanup_ok():
            try:
                assert compute() == 42
            finally:
                try:
                    cleanup()
                except OSError:
                    pass
        """
        ids, _ = _rule_ids(code)
        assert ids.count("TT004") == 3

    def test_tt005_conditional_assert_and_exemptions(self) -> None:
        code = """
        def test_if_only():
            if flag():
                assert compute() == 1

        def test_if_else_both_ok():
            if flag():
                assert compute() == 1
            else:
                assert compute() == 2

        def test_for_non_empty_ok():
            for item in items:
                assert item > 0

        def test_for_empty_literal():
            for item in []:
                assert item > 0

        def test_if_only_inside_for():
            for item in items:
                if item > 0:
                    assert item < 10
        """
        ids, _ = _rule_ids(code)
        assert ids.count("TT005") == 3

    def test_tt006_mock_return_echo_and_exemptions(self) -> None:
        code = """
        from unittest.mock import Mock

        def test_echo():
            m = Mock()
            m.return_value = 42
            res = m()
            assert res == 42

        def test_echo_direct():
            m = Mock(return_value="ok")
            assert m() == "ok"

        def test_with_sut_ok():
            m = Mock()
            m.return_value = 42
            res = service_under_test(m)
            assert res == 42

        def test_with_assert_called_ok():
            m = Mock()
            m.return_value = 42
            assert m() == 42
            m.assert_called_once()
        """
        ids, _ = _rule_ids(code)
        assert ids.count("TT006") == 2

    def test_tt007_empty_test_body(self) -> None:
        code = """
        def test_pass():
            pass

        def test_ellipsis():
            ...

        def test_docstring_only():
            \"\"\"TODO: write test.\"\"\"
        """
        ids, _ = _rule_ids(code)
        assert ids.count("TT007") == 3
        # Empty tests should report TT007 instead of redundant TT101.
        assert "TT101" not in ids

    def test_tt008_assert_inside_except_only_and_exemptions(self) -> None:
        code = """
        import pytest

        def test_bad_except_assert():
            try:
                risky()
            except ValueError as exc:
                assert "bad" in str(exc)

        def test_good_with_pytest_fail():
            try:
                risky()
            except ValueError as exc:
                assert "bad" in str(exc)
                return
            assert False

        def test_good_try_ends_with_fail():
            try:
                risky()
                pytest.fail("should have raised")
            except ValueError as exc:
                assert "bad" in str(exc)

        def test_good_with_raises():
            with pytest.raises(ValueError):
                risky()
        """
        ids, _ = _rule_ids(code)
        assert ids.count("TT008") == 2

    def test_tt008_try_star_python311(self) -> None:
        code = """
        def test_except_star():
            try:
                risky()
            except* ValueError as eg:
                assert len(eg.exceptions) == 1
        """
        ids, _ = _rule_ids(code)
        assert "TT008" in ids


class TestTier2AdvisoryRules:
    def test_tt101_no_assertion(self) -> None:
        code = """
        def test_calls_only():
            compute()

        def test_raises_ok():
            with pytest.raises(ValueError):
                compute()

        def test_mock_assert_ok(m):
            compute(m)
            m.assert_called_once_with(1)
        """
        ids, _ = _rule_ids(code)
        assert ids.count("TT101") == 1

    def test_tt102_sole_is_not_none(self) -> None:
        code = """
        def test_only_not_none():
            res = compute()
            assert res is not None

        def test_not_none_plus_value_ok():
            res = compute()
            assert res is not None
            assert res.status == "ok"
        """
        ids, _ = _rule_ids(code)
        assert ids.count("TT102") == 1

    def test_tt103_over_mocked_test(self) -> None:
        code = """
        from unittest.mock import Mock, patch

        @patch("a.b")
        @patch("c.d")
        def test_too_many_mocks(p1, p2):
            m1 = Mock()
            m2 = Mock()
            m3 = Mock()
            res = run_sut(p1, p2, m1, m2, m3)
            assert res is not None

        @patch("a.b")
        @patch("c.d")
        def test_many_mocks_strong_assert_ok(p1, p2):
            m1 = Mock()
            m2 = Mock()
            m3 = Mock()
            res = run_sut(p1, p2, m1, m2, m3)
            assert res == {"ok": True}
            assert m1.called
        """
        ids, _ = _rule_ids(code)
        assert ids.count("TT103") == 1

    def test_tt104_weak_type_only_assert(self) -> None:
        code = """
        def test_type_only():
            res = compute()
            assert isinstance(res, dict)

        def test_type_and_value_ok():
            res = compute()
            assert isinstance(res, dict)
            assert res["id"] == 1
        """
        ids, _ = _rule_ids(code)
        assert ids.count("TT104") == 1

    def test_unittest_testcase_methods_supported(self) -> None:
        code = """
        import unittest

        class MySuite(unittest.TestCase):
            def test_ok(self):
                self.assertEqual(1 + 1, 2)

            def test_empty(self):
                pass
        """
        ids, _ = _rule_ids(code)
        assert ids == ["TT007"]


class TestSuppressionsConfigAndDiff:
    def test_inline_suppression_requires_reason(self) -> None:
        code = """
        def test_suppressed():  # testtheater: ignore[TT101] -- smoke test only
            run()

        def test_missing_reason():  # testtheater: ignore[TT101]
            run()

        def test_blank_reason():  # testtheater: ignore[TT101] --
            run()

        def test_zerowidth_reason():  # testtheater: ignore[TT101] -- \u200b
            run()
        """
        ids, warnings = _rule_ids(code)
        assert ids.count("TT101") == 3
        assert len(warnings) == 3

    def test_suppression_comment_inside_string_does_not_suppress(self) -> None:
        code = '''
        def test_fake():
            note = "# testtheater: ignore[TT101] -- fake"
            return note
        '''
        ids, _ = _rule_ids(code)
        assert "TT101" in ids

    def test_syntax_error_warns_without_crashing(self) -> None:
        findings, warnings = analyze_source("def test_broken(:\n", "tests/test_bad.py")
        assert findings == []
        assert len(warnings) == 1
        assert "SyntaxError" in warnings[0]

    def test_pyproject_config_loader_and_validation(self, tmp_path: Path) -> None:
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent(
                """
                [tool.testtheater]
                include = ["tests/**"]
                exclude = ["tests/vendor/**"]
                strict = true
                ignore = ["TT104"]
                baseline = ".testtheater-baseline.json"
                """
            ),
            encoding="utf-8",
        )
        cfg = load_config(tmp_path)
        assert cfg.include == ("tests/**",)
        assert cfg.exclude == ("tests/vendor/**",)
        assert cfg.strict is True
        assert cfg.ignore == frozenset({"TT104"})
        assert cfg.baseline == ".testtheater-baseline.json"

        tests_dir = tmp_path / "tests"
        vendor_dir = tests_dir / "vendor"
        vendor_dir.mkdir(parents=True)
        (tests_dir / "test_a.py").write_text("def test_a():\n    assert isinstance(x, int)\n")
        (vendor_dir / "test_v.py").write_text("def test_v():\n    pass\n")

        res = scan_paths(tmp_path, tmp_path, cfg)
        assert res.files_scanned == 1
        assert res.findings == []

        bad_dir = tmp_path / "bad"
        bad_dir.mkdir()
        (bad_dir / "pyproject.toml").write_text("[tool.testtheater]\nstrict = 'yes'\n")
        with pytest.raises(ConfigError):
            load_config(bad_dir, stop_root=bad_dir)

    def test_parse_unified_diff_and_validate_spec(self) -> None:
        diff_text = textwrap.dedent(
            """
            diff --git a/tests/test_one.py b/tests/test_one.py
            --- a/tests/test_one.py
            +++ b/tests/test_one.py
            @@ -1,0 +5,3 @@
            @@ -10,2 +15,0 @@
            @@ -20 +25 @@
            diff --git a/tests/deleted.py b/tests/deleted.py
            --- a/tests/deleted.py
            +++ /dev/null
            @@ -1,5 +0,0 @@
            """
        ).lstrip("\n")
        parsed = parse_unified_diff(diff_text)
        assert parsed == {"tests/test_one.py": {5, 6, 7, 25}}

        pure_delete = (
            "diff --git a/tests/del.py b/tests/del.py\n"
            "+++ b/tests/del.py\n"
            "@@ -1,2 +5,0 @@\n"
        )
        assert parse_unified_diff(pure_delete) == {}

        assert validate_diff_spec("origin/main") == "origin/main...HEAD"
        assert validate_diff_spec("origin/main...HEAD") == "origin/main...HEAD"
        with pytest.raises(DiffError):
            validate_diff_spec("--exec=evil")
        with pytest.raises(DiffError):
            validate_diff_spec("")
