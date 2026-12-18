# SPDX-LICENSE-IDENTIFIER: MIT
"""数学工具包：整数运算与权重选择."""

from __future__ import annotations

from pyremu.utils.math.arith import (
    align_up,
    check_range,
    check_rv64_addr,
    is_power_of_two_in,
    quantile,
    trunc_div,
    trunc_rem,
)
from pyremu.utils.math.hash import fnv1a_32
from pyremu.utils.math.weights import (
    normalize_weights,
    sample_weighted,
    walk_weights,
)

__all__ = [
    "align_up",
    "check_range",
    "check_rv64_addr",
    "fnv1a_32",
    "is_power_of_two_in",
    "normalize_weights",
    "quantile",
    "sample_weighted",
    "walk_weights",
    "trunc_div",
    "trunc_rem",
]
