# SPDX-LICENSE-IDENTIFIER: MIT
"""libfdt.FdtSw 的写入封装与 phandle 分配器."""

from __future__ import annotations

import struct

import libfdt

from pyremu.utils.mask import mask32


class DtbWriter:
    """封装 libfdt 流式写接口, 统一管理设备树写入."""

    def __init__(self, max_size: int = 8192) -> None:
        self._sw = libfdt.FdtSw(max_size)
        self._sw.finish_reservemap()

    def begin_node(self, name: str) -> None:
        self._sw.begin_node(name)

    def end_node(self) -> None:
        self._sw.end_node()

    def property_u32(self, name: str, value: int) -> None:
        self._sw.property_u32(name, value)

    def property_string(self, name: str, value: str) -> None:
        self._sw.property_string(name, value)

    def property(self, name: str, value: bytes) -> None:
        self._sw.property(name, value)

    def property_reg(self, addr: int, size: int) -> None:
        """写入 reg 属性, 以 4 个大端 u32 编码 64 位地址与大小."""
        self._sw.property(
            "reg",
            struct.pack(
                ">IIII",
                addr >> 32,
                mask32(addr),
                size >> 32,
                mask32(size),
            ),
        )

    def to_bytes(self) -> bytes:
        return bytes(self._sw.as_fdt().as_bytearray())


class PhandleAllocator:
    """按顺序分配 phandle 编号."""

    def __init__(self, first: int) -> None:
        self._next = first

    def take(self) -> int:
        value = self._next
        self._next += 1
        return value
