# SPDX-LICENSE-IDENTIFIER: MIT
"""离散概率分布采样辅助."""

from __future__ import annotations

import math

from pyremu.basic_types import FloatValues

_MIN_LOG_ARGUMENT = 1e-300
_MAX_LOG_ARGUMENT = 1e300


def sample_geometric(
    unit: float,
    mean: float = 1.5,
) -> int:
    """由 [0, 1) 均匀随机数 unit 采样均值为 mean 的正整数几何分布.

    取值从 1 开始, 成功概率为 1 / mean, 并满足
    P(K >= n) = (1 - 1 / mean) ** (n - 1).
    """
    if mean <= 1.0:
        return 1
    tail = max(1.0 - unit, 1e-12)
    success = 1.0 / mean
    return 1 + int(math.log(tail) / math.log(1.0 - success))


def _f_log_pdf(
    x: float,
    d1: float,
    d2: float,
) -> float:
    d1 = min(max(d1, _MIN_LOG_ARGUMENT), _MAX_LOG_ARGUMENT)
    d2 = min(max(d2, _MIN_LOG_ARGUMENT), _MAX_LOG_ARGUMENT)
    x = min(max(x, _MIN_LOG_ARGUMENT), _MAX_LOG_ARGUMENT)
    scaled = min(
        max(d1 * x, _MIN_LOG_ARGUMENT),
        _MAX_LOG_ARGUMENT,
    )
    denominator = min(
        max(scaled + d2, _MIN_LOG_ARGUMENT),
        _MAX_LOG_ARGUMENT,
    )
    log_beta = (
        math.lgamma(d1 / 2.0)
        + math.lgamma(d2 / 2.0)
        - math.lgamma((d1 + d2) / 2.0)
    )
    return (
        0.5
        * (
            d1 * math.log(scaled)
            + d2 * math.log(d2)
            - (d1 + d2) * math.log(denominator)
        )
        - math.log(x)
        - log_beta
    )


def discrete_f_pmf(
    size: int,
    d1: float = 4.0,
    d2: float = 8.0,
) -> FloatValues:
    """把 F 分布在正整数 1..size 上离散化并归一化为概率质量函数.

    第 x 项对应重传次数 x 的选取概率, 形状沿用 F(d1, d2) 分布的右偏长尾.
    概率质量函数各项之和为 1.
    """
    if size <= 0:
        return ()
    if not math.isfinite(d1) or not math.isfinite(d2) or d1 <= 0.0 or d2 <= 0.0:
        return (1.0 / size,) * size
    log_values = [_f_log_pdf(float(x), d1, d2) for x in range(1, size + 1)]
    peak = max(log_values)
    weights = [math.exp(value - peak) for value in log_values]
    total = sum(weights)
    if total <= 0.0:
        return (1.0 / size,) * size
    return tuple(weight / total for weight in weights)


def sample_discrete_f(
    unit: float,
    size: int,
    d1: float = 4.0,
    d2: float = 8.0,
) -> int:
    """由 [0, 1) 均匀随机数采样离散 F 分布的重传次数, 取值为 1..size."""
    if size <= 0:
        return 0
    if not math.isfinite(unit) or unit <= 0.0:
        return 1
    if unit >= 1.0:
        return size
    pmf = discrete_f_pmf(size, d1, d2)
    cumulative = 0.0
    for x, probability in enumerate(pmf, start=1):
        cumulative += probability
        if unit < cumulative:
            return x
    return size


__all__ = ["discrete_f_pmf", "sample_discrete_f", "sample_geometric"]
