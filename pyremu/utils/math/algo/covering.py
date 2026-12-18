"""因子组合的 pair-wise 覆盖数组生成.

给定若干因子及各因子的取值, 生成一组组合, 使任意两个因子的任意取值对
至少在同一条组合中出现一次. 组合数通常远小于完整笛卡尔积 2^n.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any


def _pair_index(i: int, j: int) -> tuple[int, int]:
    return (i, j) if i < j else (j, i)


def _requirements(
    value_sets: tuple[tuple[Any, ...], ...],
) -> set[tuple[int, int, int, int]]:
    required: set[tuple[int, int, int, int]] = set()
    count = len(value_sets)
    for i in range(count):
        for j in range(i + 1, count):
            for vi in range(len(value_sets[i])):
                for vj in range(len(value_sets[j])):
                    required.add((i, vi, j, vj))
    return required


def _pair_key(
    k: int,
    vk: int,
    other: int,
    other_value: int,
) -> tuple[int, int, int, int]:
    if k < other:
        return (k, vk, other, other_value)
    return (other, other_value, k, vk)


def _score_value(
    k: int,
    vk: int,
    assigned: set[int],
    row: list[int | None],
    uncovered: set[tuple[int, int, int, int]],
) -> int:
    score = 0
    for other in assigned:
        other_value = row[other]
        if other_value is None:
            continue
        key = _pair_key(k, vk, other, other_value)
        if key in uncovered:
            score += 1
    return score


def _fill_row(
    seed: tuple[int, int, int, int],
    value_sets: tuple[tuple[Any, ...], ...],
    uncovered: set[tuple[int, int, int, int]],
) -> tuple[int, ...]:
    i, vi, j, vj = seed
    count = len(value_sets)
    row: list[int | None] = [None] * count
    row[i] = vi
    row[j] = vj
    assigned = {i, j}
    for k in range(count):
        if k in assigned:
            continue
        best_value = 0
        best_score = -1
        for vk in range(len(value_sets[k])):
            score = _score_value(k, vk, assigned, row, uncovered)
            if score > best_score:
                best_score = score
                best_value = vk
        row[k] = best_value
        assigned.add(k)
    return tuple(int(value) for value in row)


def _remove_covered(
    values: tuple[int, ...],
    uncovered: set[tuple[int, int, int, int]],
) -> None:
    for i in range(len(values)):
        for j in range(i + 1, len(values)):
            uncovered.discard((i, values[i], j, values[j]))


def pairwise_combinations(
    factors: Mapping[str, Sequence[Any]],
) -> tuple[dict[str, Any], ...]:
    """生成覆盖全部两两取值对的组合列表."""
    items = list(factors.items())
    if not items:
        return ()
    for name, values in items:
        if not values:
            raise ValueError(f"因子 {name} 没有可选值")
    if len(items) == 1:
        name, values = items[0]
        return tuple({name: value} for value in values)
    names = [name for name, _ in items]
    value_sets = tuple(tuple(values) for _, values in items)
    uncovered = _requirements(value_sets)
    rows: list[dict[str, Any]] = []
    while uncovered:
        values = _fill_row(min(uncovered), value_sets, uncovered)
        _remove_covered(values, uncovered)
        rows.append(
            {
                names[index]: value_sets[index][value]
                for index, value in enumerate(values)
            }
        )
    return tuple(rows)


__all__ = ["pairwise_combinations"]
