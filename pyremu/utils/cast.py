"""无外部依赖的类型强制转换与校验函数."""

from __future__ import annotations

from pyremu.utils.wrapper import raise_as


def cast_str(
    value: object,
    error_type: type[Exception] = ValueError,
) -> str:
    """要求 value 为字符串, 否则抛出 error_type."""
    if not isinstance(value, str):
        raise error_type("必须是字符串")
    return value


def cast_bool(
    value: object,
    error_type: type[Exception] = ValueError,
) -> bool:
    """把布尔、整数或字符串转换为布尔值.

    字符串取值为空串或 "0" 时为假, 其他非空字符串为真.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value != 0
    if isinstance(value, str):
        return value not in ("", "0")
    raise error_type("必须是布尔值")


def cast_int(
    value: object,
    error_type: type[Exception] = ValueError,
) -> int:
    """要求 value 为整数或可解析为整数的字符串."""
    if isinstance(value, bool):
        raise error_type("必须是整数")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        with raise_as(ValueError, error_type("必须是整数")):
            return int(value, 0)
    raise error_type("必须是整数")


def cast_float(
    value: object,
    error_type: type[Exception] = ValueError,
) -> float:
    """要求 value 为实数或可解析为实数的字符串."""
    if isinstance(value, bool):
        raise error_type("必须是实数")
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        with raise_as(ValueError, error_type("必须是实数")):
            return float(value)
    raise error_type("必须是实数")


def cast_hex_bytes(
    value: object,
    error_type: type[Exception] = ValueError,
) -> bytes:
    """把十六进制字符串转换为字节序列."""
    if not isinstance(value, str):
        raise error_type("必须是十六进制字符串")
    with raise_as(ValueError, error_type("无法转为十六进制")):
        return bytes.fromhex(value)
