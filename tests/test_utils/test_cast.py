"""无依赖类型转换工具的用例."""

from __future__ import annotations

import pytest

from pyremu.utils.cast import (
    cast_bool,
    cast_float,
    cast_hex_bytes,
    cast_int,
    cast_str,
)


def test_cast_str_checks_type() -> None:
    assert cast_str("abc") == "abc"
    with pytest.raises(ValueError, match="必须是字符串"):
        cast_str(1)


def test_cast_bool_handles_text_and_numbers() -> None:
    assert cast_bool("1") is True
    assert cast_bool("yes") is True
    assert cast_bool("0") is False
    assert cast_bool("") is False
    assert cast_bool(2) is True
    assert cast_bool(False) is False
    with pytest.raises(ValueError, match="布尔"):
        cast_bool([])


def test_cast_int_accepts_decimal_and_hex() -> None:
    assert cast_int("1234") == 1234
    assert cast_int("0x20") == 0x20
    assert cast_int(7) == 7
    with pytest.raises(ValueError, match="必须是整数"):
        cast_int(True)


def test_cast_float_and_hex_bytes() -> None:
    assert cast_float("0.25") == 0.25
    assert cast_float(2) == 2.0
    assert cast_hex_bytes("ef97") == b"\xef\x97"
    with pytest.raises(ValueError, match="十六进制"):
        cast_hex_bytes("zz")


def test_cast_supports_custom_error_type() -> None:
    class CustomError(Exception):
        pass

    with pytest.raises(CustomError):
        cast_int("bad", error_type=CustomError)
