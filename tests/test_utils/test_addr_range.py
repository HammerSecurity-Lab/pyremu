# SPDX-LICENSE-IDENTIFIER: MIT
"""AddrRange 区间包含与重叠判定的用例."""

from __future__ import annotations

from pyremu.basic_types import AddrRange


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
