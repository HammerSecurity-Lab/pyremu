# SPDX-LICENSE-IDENTIFIER: MIT
"""AddrRange 区间包含与重叠判定的用例."""

from __future__ import annotations

import pytest

from pyremu.basic_types import AddrRange, AddrRangeSet


def test_contains_ranges_accepts_all_ranges_inside() -> None:
    outer = AddrRange(0x1000, 0x1000)
    assert outer.contains_ranges(
        [AddrRange(0x1000, 4), AddrRange(0x1F00, 0x100)]
    )


def test_contains_ranges_rejects_range_outside() -> None:
    outer = AddrRange(0x1000, 0x1000)
    assert not outer.contains_ranges(
        [AddrRange(0x1000, 4), AddrRange(0x1FF0, 0x20)]
    )
    assert not outer.contains_ranges([AddrRange(0x0FFF, 2)])


def test_contains_ranges_accepts_empty_collection() -> None:
    assert AddrRange(0, 0).contains_ranges([])


def test_find_outside_returns_first_uncovered_range() -> None:
    outer = AddrRange(0x1000, 0x1000)
    bad = AddrRange(0x1FF0, 0x20)
    assert outer.find_outside([AddrRange(0x1000, 4), bad]) is bad
    assert outer.find_outside([AddrRange(0x1000, 4)]) is None


def test_find_free_base_aligns_and_skips_occupied_ranges() -> None:
    target = AddrRange(0x1000, 0x800)
    placed = (AddrRange(0x1000, 0x800), AddrRange(0x2000, 0x1000))
    assert target.find_free_base(0x800, placed, 0x2800) == 0x1800
    assert target.find_free_base(0x800, placed, 0x1800) is None
    assert target.find_free_base(0x1000, placed, 0x3000) is None


def test_addr_range_set_merges_and_sorts() -> None:
    ranges = AddrRangeSet(
        [
            AddrRange(0x3000, 0x100),
            AddrRange(0x1000, 0x100),
            AddrRange(0x1100, 0x100),
            AddrRange(0x1200, 0x100),
            AddrRange(0, 0),
        ]
    )
    assert [(item.base_addr, item.size) for item in ranges] == [
        (0x1000, 0x300),
        (0x3000, 0x100),
    ]
    assert len(ranges) == 2
    assert ranges.size == 0x400


@pytest.mark.parametrize(
    ("addr", "expected"),
    [
        (0x0FFF, False),
        (0x1000, True),
        (0x12FF, True),
        (0x1300, False),
        (0x30FF, True),
        (0x3100, False),
    ],
)
def test_addr_range_set_contains_boundaries(
    addr: int,
    expected: bool,
) -> None:
    ranges = AddrRangeSet([AddrRange(0x1000, 0x300), AddrRange(0x3000, 0x100)])
    assert ranges.contains(addr) is expected
    assert (addr in ranges) is expected
