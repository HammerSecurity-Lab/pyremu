# SPDX-LICENSE-IDENTIFIER: MIT
"""通用的差异比较结果与逐项比较."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, replace
from typing import TypeVar

T = TypeVar("T")
_BYTE_CHUNK = 1 << 16
_DEFAULT_MAX_RANGES = 256


@dataclass(frozen=True)
class Mismatch:
    """一处不一致."""

    rule: str
    direction: str
    index: int
    expected: object
    actual: object


Mismatches = tuple[Mismatch, ...]


@dataclass(frozen=True)
class ComparisonResult:
    """一次比较的通用结果."""

    mismatches: Mismatches

    @property
    def is_match(self) -> bool:
        return not self.mismatches


def strict_compare(
    direction: str,
    expected: Sequence[T],
    actual: Sequence[T],
    key: Callable[[T], object],
) -> list[Mismatch]:
    """按稳定键逐项比较, 返回额外、缺失与取值不等的项."""
    mismatches: list[Mismatch] = []
    total = max(len(expected), len(actual))
    base = Mismatch("", direction, 0, None, None)
    for index in range(total):
        if index >= len(expected):
            record = replace(
                base,
                rule="event.extra",
                index=index,
                actual=actual[index],
            )
        elif index >= len(actual):
            record = replace(
                base,
                rule="event.missing",
                index=index,
                expected=expected[index],
            )
        elif key(expected[index]) != key(actual[index]):
            record = replace(
                base,
                rule="event.value",
                index=index,
                expected=expected[index],
                actual=actual[index],
            )
        else:
            continue
        mismatches.append(record)
    return mismatches


@dataclass(frozen=True)
class DiffRange:
    """一段连续不同的下标区间 [start, end)."""

    start: int
    end: int


DiffRangeList = tuple[DiffRange, ...]
IndexedDiff = tuple[int, T | None, T | None]


@dataclass(frozen=True)
class DiffRanges:
    """差异下标区间、差异总数与区间总数的汇总."""

    ranges: DiffRangeList
    total: int
    range_count: int


def iter_diff_entries(
    left: Sequence[T],
    right: Sequence[T],
    chunk_size: int = _BYTE_CHUNK,
) -> Iterator[IndexedDiff[T]]:
    """按分块比较两侧序列, 逐项给出不同下标与两侧取值."""
    if chunk_size <= 0:
        raise ValueError("chunk_size 必须为正整数")
    left_length = len(left)
    right_length = len(right)
    common = min(left_length, right_length)
    for base in range(0, common, chunk_size):
        stop = min(base + chunk_size, common)
        if left[base:stop] == right[base:stop]:
            continue
        for index in range(base, stop):
            old_value = left[index]
            new_value = right[index]
            if old_value != new_value:
                yield index, old_value, new_value
    for index in range(common, max(left_length, right_length)):
        old_value = left[index] if index < left_length else None
        new_value = right[index] if index < right_length else None
        yield index, old_value, new_value


def diff_ranges(
    left: Sequence[T],
    right: Sequence[T],
    chunk_size: int = _BYTE_CHUNK,
    max_ranges: int = _DEFAULT_MAX_RANGES,
) -> DiffRanges:
    """把不同下标归并为连续区间, 只保存前 max_ranges 个区间."""
    if max_ranges <= 0:
        raise ValueError("max_ranges 必须为正整数")
    ranges: list[DiffRange] = []
    total = 0
    range_count = 0
    start: int | None = None
    end = 0
    for index, _old_value, _new_value in iter_diff_entries(
        left,
        right,
        chunk_size=chunk_size,
    ):
        total += 1
        if start is None:
            start = index
            end = index + 1
        elif index == end:
            end = index + 1
        else:
            range_count += 1
            if len(ranges) < max_ranges:
                ranges.append(DiffRange(start, end))
            start = index
            end = index + 1
    if start is not None:
        range_count += 1
        if len(ranges) < max_ranges:
            ranges.append(DiffRange(start, end))
    return DiffRanges(tuple(ranges), total, range_count)


__all__ = [
    "ComparisonResult",
    "DiffRange",
    "DiffRanges",
    "Mismatch",
    "diff_ranges",
    "iter_diff_entries",
    "strict_compare",
]
