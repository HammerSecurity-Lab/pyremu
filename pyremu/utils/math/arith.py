# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026
"""整数运算辅助: 对齐、2 的幂判定、分位数与 RV64 地址范围校验."""

from __future__ import annotations

import math


def is_power_of_two_in(value: int, minimum: int, maximum: int) -> bool:
    """判定 *value* 是 2 的幂且属于区间 [minimum, maximum]."""
    return minimum <= value <= maximum and (value & (value - 1)) == 0


def align_up(value: int, align: int) -> int:
    """value 向上对齐到 align 的整数倍。align 须为正数."""
    return (value + align - 1) // align * align


def check_range(value: int, minimum: int, maximum: int) -> bool:
    """校验 value 是否在闭区间 [minimum, maximum] 内."""
    return minimum <= value <= maximum


def trunc_div(a: int, b: int) -> int:
    """截断除法: 商向零取整; 除数为零时返回全 1.

    不使用 ``int(a / b)``: 真除法先把商舍入到双精度的 53 位有效位, 商的绝对值
    达到 2**53 之后该舍入改变结果.
    """
    if b == 0:
        return 0xFFFF_FFFF_FFFF_FFFF
    quotient = abs(a) // abs(b)
    return -quotient if (a < 0) != (b < 0) else quotient


def trunc_rem(a: int, b: int) -> int:
    """截断取余: 余数符号与被除数一致; 除数为零时返回被除数."""
    return a if b == 0 else a - trunc_div(a, b) * b


def check_rv64_addr(v: int) -> bool:
    """校验 *v* 是否在 RV64 地址范围 [0, 2^64) 内."""
    return 0 <= v < (1 << 64)


def quantile(sorted_values: list[int], ratio: float) -> int:
    """经验分位数: 最近秩法, 不假设数据服从任何分布."""
    if not sorted_values:
        return 0
    index = math.ceil(ratio * len(sorted_values)) - 1
    index = max(0, min(len(sorted_values) - 1, index))
    return sorted_values[index]
