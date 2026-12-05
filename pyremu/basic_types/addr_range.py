#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations


class AddrRange:
    """
    一段地址区间, 以起始地址与字节数表示.
    """

    base_addr: int = 0
    size: int = 0

    def __init__(self, base_addr: int = 0, size: int = 0) -> None:
        self.base_addr = base_addr
        self.size = size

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
