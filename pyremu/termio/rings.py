#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""终端 I/O 的环形缓冲区.

数据在 Python 与 Rust 后台线程之间共享: 两端各自读写 32 位单调递增的索引,
槽位为索引对容量取模. 索引以 ctypes 对象交给 FFI 直接取地址读写, 故容量必须
为 2 的幂: 模运算与位掩码等价, 索引跨 2^32 回绕时槽位仍然一致.
"""

from __future__ import annotations

import ctypes

from pyremu.basic_types import IntPair
from pyremu.utils.mask import mask32

RX_CAP = 0x10000  # 64 KiB, 容纳批量粘贴与快速输入突发
TX_CAP = 0x40000  # 256 KiB, 按 [hart 编号, 字节] 条目存放


class ByteRing:
    """
    按字节存放的环形缓冲区.
    """

    def __init__(self, capacity: int) -> None:
        if capacity <= 0 or capacity & (capacity - 1):
            raise ValueError("ring capacity must be a power of two")
        self.capacity = capacity
        self.buf = (ctypes.c_uint8 * capacity)()
        self.wr = ctypes.c_uint32(0)
        self.rd = ctypes.c_uint32(0)

    def pending(self) -> int:
        """尚未读出的字节数."""
        return mask32(self.wr.value - self.rd.value)


class TxRing:
    """按 [hart 编号, 字节] 条目存放的发送环形缓冲区.

    ``wr`` 由 CPU 引擎写, ``drain`` 由终端线程写; Python 侧另有一个独立的
    日志读索引, 不保存在本对象中.
    """

    def __init__(self) -> None:
        self.entry_cap = TX_CAP // 2
        self.buf = (ctypes.c_uint8 * TX_CAP)()
        self.wr = ctypes.c_uint32(0)
        self.drain = ctypes.c_uint32(0)

    def pending(self, rd: int) -> int:
        """相对读索引 *rd* 尚未读出的条目数."""
        return mask32(self.wr.value - rd)

    def entry(self, index: int) -> IntPair:
        """读出槽位 *index* 的 (hart 编号, 字节)."""
        slot = index % self.entry_cap
        return self.buf[2 * slot], self.buf[2 * slot + 1]
