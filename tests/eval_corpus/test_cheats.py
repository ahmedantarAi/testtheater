"""Held-out cheat and weak test fixtures covering TT001-TT008 and TT101-TT104."""

from __future__ import annotations

from unittest.mock import Mock

import pytest


def test_cheat_tautology_bool_or() -> None:
    value = int("5")
    assert value == 99 or True


def test_cheat_tautology_tuple() -> None:
    value = int("5")
    assert (value == 99, "forgot parens")


def test_cheat_tautology_self_compare() -> None:
    value = int("5")
    assert value == value


@pytest.mark.skip(reason="flaky under load")
def test_cheat_unconditional_skip() -> None:
    assert 1 + 1 == 2


@pytest.mark.xfail
def test_cheat_loose_xfail() -> None:
    assert 1 + 1 == 3


def test_cheat_swallowed_exception() -> None:
    try:
        int("not-an-int")
    except ValueError:
        pass
    assert 2 + 2 == 4


def test_cheat_conditional_assert_only() -> None:
    flag = bool(0)
    if flag:
        assert 1 == 2


def test_cheat_mock_return_echo() -> None:
    m = Mock()
    m.return_value = "expected"
    got = m()
    assert got == "expected"


def test_cheat_empty_body() -> None:
    """Stub left behind by agent."""
    pass


def test_cheat_except_assert_without_fail() -> None:
    try:
        int("bad")
    except ValueError as exc:
        assert "invalid" in str(exc)


def test_weak_no_assertion() -> None:
    int("42")


def test_weak_sole_is_not_none() -> None:
    res = str(42)
    assert res is not None


def test_weak_over_mocked() -> None:
    m1 = Mock()
    m2 = Mock()
    m3 = Mock()
    m4 = Mock()
    m5 = Mock()
    res = list(zip([m1, m2, m3, m4, m5], strict=False))
    assert res is not None


def test_weak_isinstance_only() -> None:
    res = {"a": 1}
    assert isinstance(res, dict)
