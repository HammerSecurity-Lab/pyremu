# SPDX-LICENSE-IDENTIFIER: MIT
"""区间重叠检测的用例."""

from __future__ import annotations

from pyremu.utils.math.algo.intervals import find_overlap


def test_find_overlap_returns_intersecting_pair() -> None:
    intervals = [(0x20, 0x30), (0x00, 0x10), (0x08, 0x18)]
    assert find_overlap(intervals) == (1, 2)


def test_find_overlap_rejects_touching_boundaries() -> None:
    intervals = [(0x00, 0x10), (0x10, 0x20), (0x20, 0x30)]
    assert find_overlap(intervals) is None


def test_find_overlap_accepts_single_range_and_empty_input() -> None:
    assert find_overlap([]) is None
    assert find_overlap([(0x00, 0x10)]) is None


def test_find_overlap_handles_contained_range() -> None:
    intervals = [(0x100, 0x200), (0x000, 0x300)]
    assert find_overlap(intervals) == (0, 1)


def test_find_overlap_handles_unsorted_ranges() -> None:
    intervals = [(0x300, 0x400), (0x100, 0x280), (0x250, 0x300)]
    assert find_overlap(intervals) == (1, 2)


def test_find_overlap_returns_none_for_disjoint_ranges() -> None:
    intervals = [(0x300, 0x400), (0x100, 0x200), (0x250, 0x280)]
    assert find_overlap(intervals) is None


def test_find_overlap_focus_ignores_unrelated_intersections() -> None:
    intervals = [(0x000, 0x100), (0x020, 0x080), (0x200, 0x300)]
    assert find_overlap(intervals, focus_idx=2) is None


def test_find_overlap_focus_returns_pair_containing_focus() -> None:
    intervals = [(0x000, 0x100), (0x020, 0x080), (0x200, 0x300)]
    assert find_overlap(intervals, focus_idx=1) == (0, 1)
