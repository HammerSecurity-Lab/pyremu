# SPDX-LICENSE-IDENTIFIER: MIT
"""PCIe MSI-X 表、挂起位数组与向量投递."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from pyremu.peripheral.pci.consts import (
    MSIX_MESSAGE_CTRL_ENABLE,
    MSIX_MESSAGE_CTRL_MASK,
    MSIX_TABLE_ENTRY_SIZE,
)
from pyremu.peripheral.pci.types import PciMsiXSpec


@dataclass(frozen=True, slots=True)
class PciMsiXEntry:
    """一条 MSI-X 表项的字段取值."""

    address: int
    data: int
    is_masked: bool


class PciMsiX:
    """一个功能的 MSI-X 表、挂起位数组与向量投递状态."""

    def __init__(self, spec: PciMsiXSpec) -> None:
        self.spec = spec
        self._table = bytearray(spec.table_size_bytes)
        self._pba = 0

    @property
    def vector_count(self) -> int:
        return self.spec.vector_count

    @property
    def pba_bits(self) -> int:
        return self._pba

    def contains_bar(self, offset: int, size: int) -> bool:
        """区间是否完整落在 MSI-X 表或挂起位数组内."""
        if size <= 0:
            return False
        return self._in_table(offset, size) or self._in_pba(offset, size)

    def _in_table(self, offset: int, size: int) -> bool:
        start = self.spec.table_offset
        return start <= offset and offset + size <= start + len(self._table)

    def _in_pba(self, offset: int, size: int) -> bool:
        start = self.spec.pba_offset
        return (
            start <= offset
            and offset + size <= start + self.spec.pba_size_bytes
        )

    def entry(self, vector: int) -> PciMsiXEntry:
        """读取一个向量的表项字段."""
        if not 0 <= vector < self.vector_count:
            raise IndexError(vector)
        offset = vector * MSIX_TABLE_ENTRY_SIZE
        raw = self._table[offset : offset + MSIX_TABLE_ENTRY_SIZE]
        return PciMsiXEntry(
            address=int.from_bytes(raw[0:8], "little"),
            data=int.from_bytes(raw[8:12], "little"),
            is_masked=bool(int.from_bytes(raw[12:16], "little") & 1),
        )

    def read(self, offset: int, size: int) -> bytes:
        """读取 MSI-X 表或挂起位数组中的字节."""
        if self._in_table(offset, size):
            local = offset - self.spec.table_offset
            return bytes(self._table[local : local + size])
        if self._in_pba(offset, size):
            local = offset - self.spec.pba_offset
            value = self._pba >> (8 * local)
            return bytes((value >> (8 * index)) & 0xFF for index in range(size))
        return b"\x00" * size

    def write(
        self,
        offset: int,
        data: bytes,
        control: int,
        writer: Callable[[int, int], bool],
    ) -> None:
        """写入 MSI-X 表项; 解除屏蔽后尝试投递挂起的向量."""
        if not self._in_table(offset, len(data)):
            return
        local = offset - self.spec.table_offset
        self._table[local : local + len(data)] = data
        if local < len(self._table):
            vector = local // MSIX_TABLE_ENTRY_SIZE
        else:
            vector = 0
        self.sync_pending(control, writer, vector)

    def raise_vector(
        self,
        vector: int,
        control: int,
        writer: Callable[[int, int], bool],
    ) -> bool:
        """置位向量挂起位并按掩码状态投递 MSI."""
        if not 0 <= vector < self.vector_count:
            return False
        self._pba |= 1 << vector
        return self._try_deliver(vector, control, writer)

    def sync_pending(
        self,
        control: int,
        writer: Callable[[int, int], bool],
        only_vector: int | None = None,
    ) -> None:
        """尝试投递全部或单个挂起向量."""
        if only_vector is not None:
            if self._pba & (1 << only_vector):
                self._try_deliver(only_vector, control, writer)
            return
        pending = self._pba
        while pending:
            bit = pending & -pending
            vector = bit.bit_length() - 1
            pending &= pending - 1
            self._try_deliver(vector, control, writer)

    def _try_deliver(
        self,
        vector: int,
        control: int,
        writer: Callable[[int, int], bool],
    ) -> bool:
        if not self._is_deliverable(vector, control):
            return False
        entry = self.entry(vector)
        if entry.address == 0:
            return False
        if not writer(entry.address, entry.data):
            return False
        self._pba &= ~(1 << vector)
        return True

    def _is_deliverable(self, vector: int, control: int) -> bool:
        if not control & MSIX_MESSAGE_CTRL_ENABLE:
            return False
        if control & MSIX_MESSAGE_CTRL_MASK:
            return False
        return not self.entry(vector).is_masked

    def reset(self) -> None:
        """复位 MSI-X 表与挂起位数组."""
        self._table[:] = b"\x00" * len(self._table)
        self._pba = 0


__all__ = ["PciMsiX", "PciMsiXEntry"]
