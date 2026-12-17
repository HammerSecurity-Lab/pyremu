#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026
# Created at 2026/06/09 星期二

"""
SiFive 兼容的 CLINT (Core Local Interruptor) 设备。

CLINT 提供:
- 核间中断: 通过内存映射的 msip 寄存器, hart A 写 hart B 的 msip, hart B
            随后收到机器软件中断
- 定时器中断: 每个 hart 有独立的 mtimecmp, 当 mtime >= mtimecmp 时触发
              机器定时器中断
- 全局计数器: mtime, 单调递增

寄存器布局, 按 SiFive 标准, 基址为 0x0200_0000:
    MSIP_BASE     = 0x0000, 每个 hart 4 字节, bit 0 为软件中断挂起位
    MTIMECMP_BASE = 0x4000, 每个 hart 8 字节
    time_base_val    = 0xBFF8, 8 字节, 全局共享

同时实现 InterruptController 和 Device 接口, 以便 Bus 和 Emulator 使用。
"""

from pyremu.interrupt.consts import (
    CLINT_BASE,
    CLINT_INT_PRIORITY,
    CLINT_MTIME_OFFSET,
    CLINT_MTIMECMP_OFFSET,
    CLINT_SIZE,
)
from pyremu.interrupt.controller import (
    INT_SOURCE_MIP_MASK,
    InterruptController,
    IntSource,
)
from pyremu.memory.bus import Device
from pyremu.utils.mask import mask64


def _read_u64_bytes(val: int, byte_off: int, size: int) -> bytes:
    """从 64 位寄存器的第 byte_off 个字节起取出 size 个字节.

    寄存器值先按 64 位截断; 越过寄存器末尾的部分读为 0.
    """
    raw = mask64(val).to_bytes(8, "little", signed=False)
    chunk = raw[byte_off : byte_off + size]
    return chunk + b"\x00" * (size - len(chunk))


def _write_u64_bytes(cur: int, byte_off: int, data: bytes) -> int | None:
    """把 data 自 64 位寄存器的第 byte_off 个字节起写入, 返回合并后的值.

    写入越过寄存器末尾时返回 None, 调用方据此丢弃该次写入.
    """
    if byte_off + len(data) > 8:
        return None
    raw = bytearray(mask64(cur).to_bytes(8, "little", signed=False))
    raw[byte_off : byte_off + len(data)] = data
    return int.from_bytes(raw, "little", signed=False)


class CLINT(InterruptController, Device):
    """SiFive 兼容 CLINT 设备.

    同时实现:
    - InterruptController: Emulator 用于中断轮询和 IPI
    - Device:              Bus 用于内存映射读写
    """

    def __init__(self, harts_num: int, base_addr: int = CLINT_BASE) -> None:
        self._harts_num = harts_num
        self.base_addr = base_addr
        self.size = CLINT_SIZE

        # 每个 hart 的 MSIP: bit 0 有效
        self._msip = [0] * harts_num

        # 每个 hart 的 MTIMECMP: 64-bit, 上电默认 0 (未配置)
        self._mtimecmp = [0] * harts_num

        # 全局 MTIME: 64-bit
        self._mtime = 0

    def check_interrupt(
        self, hart_id: int
    ) -> tuple[bool, int, IntSource | None]:
        """检查 hart 的中断挂起状态.

        返回 (has_pending, mip_value, highest_source).
        注意: 这里只返回 mip 值, mie 的检查由 Hart 负责.
        """
        mip = 0

        # MSIP: Machine Software Interrupt
        if self._msip[hart_id] & 1:
            mip |= INT_SOURCE_MIP_MASK[IntSource.MSI]

        # MTIP: Machine Timer Interrupt
        cmp_val = self._mtimecmp[hart_id]
        if cmp_val > 0 and self._mtime >= cmp_val:
            mip |= INT_SOURCE_MIP_MASK[IntSource.MTI]

        # 按优先级找最高优先级的待处理中断.
        # 用预计算元组替代 Enum 迭代 + dict 查找, 避免每条指令:
        #   - Enum.__iter__ 调用 (1M/s)
        #   - Enum.__hash__ 调用 (6M/s)
        #   - dict.__getitem__ 开销
        highest = None
        for mask, src in CLINT_INT_PRIORITY:
            if mip & mask:
                highest = src
                break

        has_pending = mip != 0 and highest is not None
        return has_pending, mip, highest

    def send_ipi(self, target_hart_id: int) -> None:
        """向目标 hart 发送 IPI (置位 MSIP)."""
        if 0 <= target_hart_id < self._harts_num:
            self._msip[target_hart_id] |= 1

    def clear_ipi(self, hart_id: int) -> None:
        """清除 hart 的软件中断挂起位."""
        if 0 <= hart_id < self._harts_num:
            self._msip[hart_id] &= ~1

    def get_mtime(self) -> int:
        """返回当前全局时钟值."""
        return self._mtime

    def get_mtimecmp(self, hart_id: int) -> int:
        """返回指定 hart 的 mtimecmp 值 (裸值, 不做 >0 过滤)."""
        if not (0 <= hart_id < self._harts_num):
            return 0
        return self._mtimecmp[hart_id]

    def set_mtimecmp(self, hart_id: int, val: int) -> None:
        """设置指定 hart 的定时器比较值."""
        if 0 <= hart_id < self._harts_num:
            self._mtimecmp[hart_id] = mask64(val)

    def tick(self, cycles: int = 1) -> None:
        """推进全局时钟."""
        self._mtime = mask64(self._mtime + cycles)

    def read(self, offset: int, size: int) -> bytes:
        """读取 CLINT 内存映射寄存器.

        offset 是相对于 CLINT base_addr 的偏移. 64 位寄存器内按字节偏移读取,
        读取宽度小于寄存器宽度时返回自该偏移起的低字节.
        """
        # MSIP 区域: offset 0x0000..0x3FFC
        if offset < CLINT_MTIMECMP_OFFSET:
            hart_id = offset // 4
            if 0 <= hart_id < self._harts_num:
                return _read_u64_bytes(
                    self._msip[hart_id] & 1, offset % 4, size
                )
            return b"\x00" * size

        # MTIMECMP 区域: offset 0x4000..0xBFF7
        if offset < CLINT_MTIME_OFFSET:
            local_off = offset - CLINT_MTIMECMP_OFFSET
            hart_id = local_off // 8
            if 0 <= hart_id < self._harts_num:
                return _read_u64_bytes(
                    self._mtimecmp[hart_id], local_off % 8, size
                )
            return b"\x00" * size

        # MTIME 寄存器: offset 0xBFF8
        if CLINT_MTIME_OFFSET <= offset < CLINT_MTIME_OFFSET + 8:
            return _read_u64_bytes(
                self._mtime, offset - CLINT_MTIME_OFFSET, size
            )

        return b"\x00" * size

    def write(self, offset: int, data: bytes) -> None:
        """写入 CLINT 内存映射寄存器.

        offset 是相对于 CLINT base_addr 的偏移. 64 位寄存器内按字节偏移写入,
        未覆盖的字节保持原值.
        """
        val = int.from_bytes(data, "little", signed=False)

        # MSIP 区域
        if offset < CLINT_MTIMECMP_OFFSET:
            hart_id = offset // 4
            if 0 <= hart_id < self._harts_num:
                self._msip[hart_id] = val & 1
                return

        # MTIMECMP 区域
        if offset < CLINT_MTIME_OFFSET:
            local_off = offset - CLINT_MTIMECMP_OFFSET
            hart_id = local_off // 8
            if 0 <= hart_id < self._harts_num:
                merged = _write_u64_bytes(
                    self._mtimecmp[hart_id], local_off % 8, data
                )
                if merged is not None:
                    self._mtimecmp[hart_id] = merged
                    return

        # MTIME 寄存器
        if CLINT_MTIME_OFFSET <= offset < CLINT_MTIME_OFFSET + 8:
            merged = _write_u64_bytes(
                self._mtime, offset - CLINT_MTIME_OFFSET, data
            )
            if merged is not None:
                self._mtime = merged

    def snapshot_state(self) -> dict:
        """导出时钟与每 hart 的比较值、软件中断位."""
        return {
            "mtime": int(self._mtime),
            "mtimecmp": [int(v) for v in self._mtimecmp],
            "msip": [int(v) for v in self._msip],
        }

    def restore_state(self, state: dict) -> None:
        """恢复时钟、比较值与软件中断位."""
        mtimecmp = [int(v) for v in state["mtimecmp"]]
        msip = [int(v) for v in state["msip"]]
        if len(mtimecmp) != self._harts_num or len(msip) != self._harts_num:
            raise ValueError("CLINT hart 数量与快照不一致")
        self._mtime = mask64(int(state["mtime"]))
        self._mtimecmp = [mask64(v) for v in mtimecmp]
        self._msip = [v & 1 for v in msip]

    @property
    def harts_num(self) -> int:
        return self._harts_num
