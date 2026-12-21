"""Held-out clean test idioms modeled on real-world pytest OSS repositories."""

from __future__ import annotations

import sys
import unittest
from unittest.mock import Mock, patch

import pytest


def test_try_pytest_fail_with_except_pass() -> None:
    try:
        raise TimeoutError("simulated timeout")
        pytest.fail("Expected timeout")
    except TimeoutError:
        pass


def test_deliberate_raise_for_teardown_semantics() -> None:
    cleaned: list[object] = []
    try:
        raise RuntimeError("dummy")
    except RuntimeError:
        pass
    cleaned.append(None)
    assert cleaned == [None]


def test_assertion_error_fallback_idiom() -> None:
    lines = ["1", "2"]
    try:
        assert lines == ["1", "2"]
    except AssertionError:
        assert lines == ["2", "1"]


def test_guard_style_if_pytest_fail() -> None:
    unmapped: set[str] = set()
    if unmapped:
        pytest.fail(f"Unmapped items: {unmapped}")


@pytest.mark.parametrize("value,is_valid", [("ok", True), ("", False)])
def test_parametrized_if_raises_else_call(value: str, is_valid: bool) -> None:
    def check(val: str) -> str:
        if not val:
            raise ValueError("empty")
        return val

    if not is_valid:
        with pytest.raises(ValueError):
            check(value)
    else:
        check(value)


@pytest.mark.parametrize("flag", [True, False])
class TestClassLevelParametrize:
    def test_branches_with_raises(self, flag: bool) -> None:
        if flag:
            with pytest.raises(KeyError):
                {}["missing"]
        else:
            int("42")


def test_finally_cleanup_swallow_exempt() -> None:
    try:
        assert 2 + 2 == 4
    finally:
        try:
            raise OSError("temp cleanup")
        except OSError:
            pass


def test_if_else_both_assert() -> None:
    flag = bool(1)
    if flag:
        assert 1 + 1 == 2
    else:
        assert 2 + 2 == 4


def test_for_loop_assert() -> None:
    for item in [1, 2, 3]:
        assert item > 0


@pytest.mark.xfail(strict=True, reason="tracked bug")
def test_strict_xfail_allowed() -> None:
    assert 1 == 2


@pytest.mark.skipif(sys.platform == "win32", reason="platform specific")
def test_skipif_allowed() -> None:
    assert len("ok") == 2


def test_conditional_skip_allowed() -> None:
    available = True
    if not available:
        pytest.skip("optional dependency missing")
    assert len("ok") == 2


def test_mock_passed_to_sut() -> None:
    dep = Mock()
    dep.return_value = 99

    def sut(fn: object) -> int:
        assert callable(fn)
        return 99

    assert sut(dep) == 99


def test_mock_verified_with_assert_called() -> None:
    dep = Mock(return_value="ok")
    assert dep() == "ok"
    dep.assert_called_once()


def test_impure_self_compare_allowed() -> None:
    it = iter([1, 1])
    assert next(it) == next(it)


def test_many_mocks_with_strong_asserts() -> None:
    with (
        patch("os.getcwd", return_value="/tmp"),
        patch("os.getpid", return_value=1),
        patch("os.cpu_count", return_value=4),
        patch("os.name", "posix"),
    ):
        m = Mock(return_value={"ok": True})
        res = m()
        assert res == {"ok": True}
        m.assert_called_once()


def test_flag_capture_in_except() -> None:
    caught = False
    try:
        int("nope")
    except ValueError:
        caught = True
    assert caught is True


def test_try_except_with_else_fail() -> None:
    try:
        int("nope")
    except ValueError as exc:
        assert "invalid literal" in str(exc)
    else:
        pytest.fail("Expected ValueError")


class TestUnittestStyle(unittest.TestCase):
    def test_assert_equal(self) -> None:
        self.assertEqual(len([1, 2, 3]), 3)
