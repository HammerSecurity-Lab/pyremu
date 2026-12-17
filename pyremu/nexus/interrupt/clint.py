#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""CLINT 的加速执行上下文与编组."""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
from typing import Any

from pyremu.lib import defs_gen
from pyremu.nexus.mem import addr_or_zero


@dataclass(slots=True)
class ClintInfo:
    """CLINT 状态."""

    mtime: int = 0
    mtimecmp: Any = None
    msip: Any = None
    base: int = 0
    timebase_hz: int = 10_000_000  # mtime 时钟源频率
    frac: int = 0  # 指令计数换算 mtime 时无法整除时间单位所剩余下来的余数


class ClintMarshal:
    """CLINT 状态在调用期间的 ctypes 副本: 调用前写入, 返回后回读."""

    def __init__(self, clint: ClintInfo | None, harts_num: int) -> None:
        nh = self.harts_num = max(int(harts_num), 1)
        self.mtime = ctypes.c_uint64(0)
        self.frac = ctypes.c_uint64(0)
        self.mtimecmp = (ctypes.c_uint64 * nh)()
        self.msip = (ctypes.c_uint8 * nh)()
        if clint is None:
            for i in range(nh):
                self.mtimecmp[i] = 0xFFFF_FFFF_FFFF_FFFF
        else:
            self.mtime.value = clint.mtime
            self.frac.value = clint.frac
            if clint.mtimecmp:
                for i in range(min(nh, len(clint.mtimecmp))):
                    self.mtimecmp[i] = int(clint.mtimecmp[i])
            else:
                for i in range(nh):
                    self.mtimecmp[i] = 0xFFFF_FFFF_FFFF_FFFF
            if clint.msip:
                for i in range(min(nh, len(clint.msip))):
                    self.msip[i] = int(clint.msip[i])

        self.ctx = defs_gen.FfiClintCtx()
        self.ctx.mtime = ctypes.addressof(self.mtime)
        self.ctx.mtime_frac = ctypes.addressof(self.frac)
        self.ctx.mtimecmp = ctypes.addressof(self.mtimecmp)
        self.ctx.msip = ctypes.addressof(self.msip)
        self.ctx.base = clint.base if clint is not None else 0
        self.ctx.timebase_hz = clint.timebase_hz if clint is not None else 0

    def sync_back(self, clint: ClintInfo | None) -> None:
        """把引擎改写后的 mtime、mtimecmp 与 msip 复制回调用方的 ClintInfo.

        mtime 由引擎逐指令按原子操作推进; mtimecmp 与 msip 可能被引擎内的
        内联 CLINT 处理改写, 两者都要回读.
        """
        if clint is None:
            return
        clint.mtime = self.mtime.value
        clint.frac = self.frac.value
        if clint.msip:
            for i in range(min(self.harts_num, len(clint.msip))):
                clint.msip[i] = int(self.msip[i])
        if clint.mtimecmp:
            for i in range(min(self.harts_num, len(clint.mtimecmp))):
                clint.mtimecmp[i] = int(self.mtimecmp[i])


@dataclass(slots=True)
class InterruptRunConfig:
    """中断分组: CLINT 状态与外部中断上下文."""

    clint: ClintInfo | None = None
    ext_irq: Any = None  # FfiExtIrqCtx: 外部中断上下文


@dataclass(slots=True)
class IntrParts:
    """中断分组的编组产物: 中断上下文、CLINT 副本与外部中断地址."""

    ctx: Any  # FfiInterruptCtx
    clint: ClintMarshal
    ext_irq: int


def build_intr_ffi(
    intr: InterruptRunConfig,
    harts_num: int,
) -> IntrParts:
    """构造中断分组: CLINT 副本与外部中断地址."""
    clint = ClintMarshal(intr.clint, harts_num)
    ctx = defs_gen.FfiInterruptCtx()
    ctx.clint = ctypes.addressof(clint.ctx)
    return IntrParts(ctx=ctx, clint=clint, ext_irq=addr_or_zero(intr.ext_irq))
