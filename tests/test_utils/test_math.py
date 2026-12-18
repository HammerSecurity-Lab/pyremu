# SPDX-LICENSE-IDENTIFIER: MIT
"""权重归一化与加权选择的用例."""

from __future__ import annotations

import random

import pytest

from pyremu.utils.math import (
    normalize_weights,
    quantile,
    sample_weighted,
    walk_weights,
)
from pyremu.utils.math.algo import pairwise_combinations


def test_normalize_weights_scales_to_unit_sum() -> None:
    weights = normalize_weights((2.0, 3.0, 5.0))
    assert weights == pytest.approx((0.2, 0.3, 0.5))
    assert sum(weights) == pytest.approx(1.0)


@pytest.mark.parametrize(
    ("weights", "expected"),
    [
        ((0.0, 0.0), (0.0, 0.0)),
        ((1.0, -0.1), (1.0, 0.0)),
        ((-1.0, -2.0), (0.0, 0.0)),
    ],
)
def test_normalize_weights_handles_nonpositive(
    weights: tuple[float, ...],
    expected: tuple[float, ...],
) -> None:
    assert normalize_weights(weights) == pytest.approx(expected)


@pytest.mark.parametrize(
    ("unit", "expected"),
    [(0.0, 0), (0.49, 0), (0.5, 2), (0.99, 2)],
)
def test_sample_weighted_selects_by_interval(
    unit: float,
    expected: int,
) -> None:
    assert sample_weighted((1.0, 0.0, 1.0), unit) == expected


def test_sample_weighted_zero_sum_returns_none() -> None:
    assert sample_weighted((0.0, 0.0), 0.5) is None


def test_sample_weighted_rejects_invalid_unit() -> None:
    with pytest.raises(ValueError):
        sample_weighted((1.0,), 1.0)


def test_walk_weights_clamps_negative_values() -> None:
    rng = random.Random(1)
    stepped = walk_weights((0.0, 1.0, 2.0), 5.0, rng)
    assert len(stepped) == 3
    assert all(weight >= 0.0 for weight in stepped)
    expected = walk_weights((0.0, 1.0, 2.0), 5.0, random.Random(1))
    assert stepped == expected


def test_quantile_uses_nearest_rank() -> None:
    assert quantile([], 0.5) == 0
    assert quantile([1, 2, 3, 4], 0.5) == 2
    assert quantile([1, 2, 3, 4], 0.95) == 4
    assert quantile([1, 2, 3], 0.0) == 1


def test_pairwise_combinations_covers_binary_factor_pairs() -> None:
    factors = {f"f{i}": (False, True) for i in range(4)}
    rows = pairwise_combinations(factors)
    assert 0 < len(rows) < 2 ** len(factors)
    for left in factors:
        for right in factors:
            if left >= right:
                continue
            pairs = {(row[left], row[right]) for row in rows}
            assert pairs == {
                (False, False),
                (False, True),
                (True, False),
                (True, True),
            }


def test_pairwise_combinations_handles_empty_and_single_factor() -> None:
    assert pairwise_combinations({}) == ()
    rows = pairwise_combinations({"mode": ("a", "b")})
    assert rows == ({"mode": "a"}, {"mode": "b"})
