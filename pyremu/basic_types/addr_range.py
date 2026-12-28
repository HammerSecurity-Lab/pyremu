#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass


@dataclass(eq=False, repr=False)
class AddrRange:
    """
    一段地址区间, 以起始地址与字节数表示.
    """

    base_addr: int = 0
    size: int = 0

    @property
    def base(self) -> int:
        return self.base_addr

    @property
    def end(self) -> int:
        """区间的上界, 不含该地址."""
        return self.base_addr + self.size

    def overlaps(self, other: AddrRange) -> bool:
        """本区间与 other 是否重叠"""
        return self.base_addr < other.end and other.base_addr < self.end

    def contains(self, addr: int) -> bool:
        """判定 addr 是否属于本区间."""
        return self.base_addr <= addr < self.end

    def contains_range(self, addr: int, size: int) -> bool:
        """判定区间 [addr, addr + size) 是否完整落在本区间内."""
        return self.contains(addr) and addr + size <= self.end

    def contains_ranges(self, ranges: Iterable[AddrRange]) -> bool:
        """判定一组区间是否全部完整落在本区间内."""
        return all(
            self.contains_range(region.base_addr, region.size)
            for region in ranges
        )

    def find_outside(self, ranges: Iterable[AddrRange]) -> AddrRange | None:
        """返回第一个未完整落在本区间内的区间; 全部包含时返回 None."""
        for region in ranges:
            if not self.contains_range(region.base_addr, region.size):
                return region
        return None

    def find_free_base(
        self,
        align: int,
        placed: Iterable[AddrRange],
        limit: int,
    ) -> int | None:
        """按 align 对齐寻找不与 placed 重叠且不超过 limit 的起始地址."""
        if align <= 0:
            raise ValueError("对齐字节数须为正整数")
        occupied = tuple(placed)
        base = self.base_addr
        while True:
            base = (base + align - 1) // align * align
            candidate = AddrRange(base, self.size)
            if base >= limit or candidate.end > limit:
                return None
            conflict = next(
                (other for other in occupied if candidate.overlaps(other)),
                None,
            )
            if conflict is None:
                return base
            base = conflict.end


class AddrRangeSet:
    """按起始地址排序并合并后的地址区间集合."""

    def __init__(self, ranges: Iterable[AddrRange] = ()) -> None:
        merged: list[AddrRange] = []
        ordered = sorted(
            (item for item in ranges if item.size > 0),
            key=lambda item: item.base_addr,
        )
        for item in ordered:
            if not merged or item.base_addr > merged[-1].end:
                merged.append(item)
                continue
            last = merged[-1]
            if item.end <= last.end:
                continue
            merged[-1] = AddrRange(
                last.base_addr,
                item.end - last.base_addr,
            )
        self.ranges = tuple(merged)

    @property
    def size(self) -> int:
        return sum(item.size for item in self.ranges)

    def contains(self, addr: int) -> bool:
        low = 0
        high = len(self.ranges)
        while low < high:
            middle = (low + high) // 2
            if self.ranges[middle].base_addr <= addr:
                low = middle + 1
            else:
                high = middle
        return low > 0 and self.ranges[low - 1].contains(addr)

    def __contains__(self, addr: int) -> bool:
        return self.contains(addr)

    def __iter__(self) -> Iterator[AddrRange]:
        return iter(self.ranges)

    def __len__(self) -> int:
        return len(self.ranges)

    def __bool__(self) -> bool:
        return bool(self.ranges)
