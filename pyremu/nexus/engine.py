#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""加速执行引擎的一次连续执行: hart 配置与各分组的编组调用.

设备分组的配置与编组位于 :mod:`pyremu.nexus.peripheral` 与
:mod:`pyremu.nexus.interrupt`, 内存分组位于 :mod:`pyremu.nexus.mem`.
本模块只保留处理器侧的编组与 ``run_parallel`` 调用.
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass, field
from typing import Any

from pyremu.lib import defs_gen, loaded_lib
from pyremu.nexus.config import DeviceRunConfig
from pyremu.nexus.hook import HookContextBuilder
from pyremu.nexus.interrupt import (
    build_intr_ffi,
    InterruptRunConfig,
)
from pyremu.nexus.mem import addr_or_zero, build_mem_ffi, MemRunConfig
from pyremu.nexus.parts import FfiParts
from pyremu.nexus.peripheral.build import build_device_ffi
from pyremu.nexus.peripheral.virtio import FFI_DEV_KIND_VIRTIO
from pyremu.utils.mask import mask64


@dataclass(slots=True)
class HartRunConfig:
    """hart 分组: 每 hart 的状态数组、指令组输出与停止标志."""

    states: Any  # ctypes array of HartState
    harts_num: int
    result: Any  # InstrToBeExec
    stop_flag: Any = None  # Ctrl+Q 与设备共用的ctypes.c_uint8停止标志
    bp_addrs: list[int] | None = None


@dataclass(slots=True)
class RunConfig:
    """一次 run_parallel 调用的输入, 按职责分为四组."""

    hart: HartRunConfig
    mem: MemRunConfig
    device: DeviceRunConfig = field(default_factory=DeviceRunConfig)
    interrupt: InterruptRunConfig = field(default_factory=InterruptRunConfig)
    hook: HookContextBuilder | None = None


def _build_bp_ffi(bp_addrs: list[int] | None) -> FfiParts:
    ffi = defs_gen.FfiBpCtx()
    if not bp_addrs:
        return FfiParts(ffi)
    arr = (ctypes.c_uint64 * len(bp_addrs))()
    for i, addr in enumerate(bp_addrs):
        arr[i] = mask64(addr)
    ffi.addrs = ctypes.addressof(arr)
    ffi.count = len(bp_addrs)
    return FfiParts(ffi, (arr,))


def _build_hart_ffi(hart: HartRunConfig) -> defs_gen.FfiHartCtx:
    """构造 hart 分组的 FFI 结构; ext_irq 由中断分组给出, 见 run_parallel."""
    ffi = defs_gen.FfiHartCtx()
    ffi.states = ctypes.addressof(hart.states) if hart.states is not None else 0
    ffi.harts_num = hart.harts_num
    ffi.instr_group = ctypes.addressof(hart.result)
    ffi.stop_flag = addr_or_zero(hart.stop_flag)
    return ffi


def kick_harts() -> None:
    """唤醒本轮全部 hart 与看门狗线程."""
    lib = loaded_lib()
    if lib is not None:
        lib.native_kick_harts()


VirtIoCtxs = tuple[defs_gen.FfiVirtIoCtx, ...]


def run_parallel(cfg: RunConfig) -> VirtIoCtxs:
    lib = loaded_lib()
    if lib is None:
        return ()

    hart_ctx = _build_hart_ffi(cfg.hart)
    mem_parts = build_mem_ffi(cfg.mem)
    dev_parts = build_device_ffi(cfg.device)
    intr_parts = build_intr_ffi(cfg.interrupt, cfg.hart.harts_num)
    bp_parts = _build_bp_ffi(cfg.hart.bp_addrs)
    hook_parts = cfg.hook.build() if cfg.hook is not None else None

    # ext_irq 与通用钩子上下文不属于其他分组, 由装配方写入 hart 上下文.
    hart_ctx.ext_irq = intr_parts.ext_irq
    if hook_parts is not None:
        hart_ctx.hook = ctypes.addressof(hook_parts.ctx)

    lib.run_parallel(
        ctypes.byref(hart_ctx),
        ctypes.byref(mem_parts.ctx),
        ctypes.byref(intr_parts.ctx),
        ctypes.byref(dev_parts.ctx),
        ctypes.byref(bp_parts.ctx),
        ctypes.byref(mem_parts.tlb),
    )
    intr_parts.clint.sync_back(cfg.interrupt.clint)

    # 返回全部 virtio 设备的 FFI 结构, 调用方按基址读回被引擎改动的字段.
    return tuple(
        part.ctx
        for part in dev_parts.parts
        if part.is_present and part.kind == FFI_DEV_KIND_VIRTIO
    )
