# SPDX-LICENSE-IDENTIFIER: MIT
"""权重归一化与加权选择的用例."""

from __future__ import annotations

import random

import pytest

from pyremu.utils.math import (
    normalize_weights,
    sample_weighted,
    walk_weights,
)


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
