# SPDX-LICENSE-IDENTIFIER: MIT
"""权重归一化与加权选择的用例."""

from __future__ import annotations

import random

import pytest

from pyremu.utils.math import (
    discrete_f_pmf,
    normalize_weights,
    quantile,
    sample_discrete_f,
    sample_geometric,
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


def test_discrete_f_pmf_is_normalized_and_f_shaped() -> None:
    pmf = discrete_f_pmf(8)
    assert len(pmf) == 8
    assert sum(pmf) == pytest.approx(1.0)
    assert all(probability > 0.0 for probability in pmf)
    assert all(pmf[index] > pmf[index + 1] for index in range(len(pmf) - 1))
    assert discrete_f_pmf(0) == ()
    fallback = discrete_f_pmf(3, d1=0.0, d2=8.0)
    assert fallback == pytest.approx((1.0 / 3.0,) * 3)


def test_sample_discrete_f_maps_unit_interval() -> None:
    assert sample_discrete_f(0.0, 5) == 1
    assert sample_discrete_f(0.999999, 5) == 5
    assert sample_discrete_f(0.5, 0) == 0
    samples = {sample_discrete_f(index / 10.0, 5) for index in range(10)}
    assert samples <= {1, 2, 3, 4, 5}


def test_sample_geometric_has_mean_and_heavy_tail() -> None:
    rng = random.Random(7)
    samples = [sample_geometric(rng.random()) for _ in range(20000)]
    mean = sum(samples) / len(samples)
    tail = sum(1 for item in samples if item >= 5) / len(samples)
    assert 1.4 < mean < 1.6
    assert 0.008 < tail < 0.018


def test_sample_geometric_boundaries_and_invalid_mean() -> None:
    assert sample_geometric(0.0) == 1
    assert sample_geometric(0.99) >= 4
    assert sample_geometric(0.5, mean=1.0) == 1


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
