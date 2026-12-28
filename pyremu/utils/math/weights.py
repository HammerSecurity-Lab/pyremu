# SPDX-LICENSE-IDENTIFIER: MIT
"""权重归一化与按权重选择下标的用例."""

from __future__ import annotations

from collections.abc import Sequence
import random

from pyremu.basic_types import FloatValues


def normalize_weights(weights: Sequence[float]) -> FloatValues:
    """把权重按总和归一化为概率; 负权重按 0 处理, 总和非正时返回全零."""
    values = tuple(max(0.0, float(weight)) for weight in weights)
    total = sum(values)
    if total <= 0.0:
        return tuple(0.0 for _ in values)
    return tuple(weight / total for weight in values)


def walk_weights(
    weights: Sequence[float],
    step: float,
    rng: random.Random,
) -> FloatValues:
    """给每个权重加上 [-step, step] 的均匀增量并将下限截断为零."""
    return tuple(
        max(0.0, weight + rng.uniform(-step, step)) for weight in weights
    )


def sample_weighted(weights: Sequence[float], unit: float) -> int | None:
    """按归一化权重与 [0, 1) 随机数选出一个下标; 总权重为零时返回 None."""
    if not 0.0 <= unit < 1.0:
        raise ValueError("unit 必须位于 [0, 1) 区间")
    normalized = normalize_weights(weights)
    cumulative = 0.0
    for index, weight in enumerate(normalized):
        cumulative += weight
        if unit < cumulative:
            return index
    for index in range(len(normalized) - 1, -1, -1):
        if normalized[index] > 0.0:
            return index
    return None
