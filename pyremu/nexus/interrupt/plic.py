#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""PLIC 的加速执行上下文与编组."""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
from typing import Any

from pyremu.lib import defs_gen
from pyremu.nexus.parts import FfiParts

# 引擎侧的设备类别, 与 Rust 的 FFI_DEV_KIND_* 一致.
FFI_DEV_KIND_PLIC = 3


@dataclass(slots=True)
class PlicInfo:
    """PLIC 内联上下文: 数组由 PLIC 对象持有, Rust 在加速执行内联读写.

    数组在该对象生命周期内保持同一份, 设备线程经 set_irq 设置 pending 与 level,
    使批次内新到达的设备中断对 Rust 内联仲裁可见.
    """

    base: int = 0
    irqs_num: int = 0
    num_contexts: int = 0
    priority: Any = None  # ctypes array of uint8 (irqs_num+1)
    pending: Any = None  # ctypes array of uint8 (irqs_num+1)
    level: Any = None  # ctypes array of uint8 (irqs_num+1)
    enable: Any = None  # ctypes array of uint32 (num_contexts * num_words)
    threshold: Any = None  # ctypes array of uint8 (num_contexts)
    claimed: Any = None  # ctypes array of uint32 (num_contexts)


def build_plic_ffi(plic: PlicInfo | None) -> FfiParts:
    ffi = defs_gen.FfiPlicCtx()
    if plic is None or plic.base == 0:
        return FfiParts(ffi, is_present=False, kind=FFI_DEV_KIND_PLIC)
    ffi.base = plic.base
    ffi.irqs_num = plic.irqs_num
    ffi.num_contexts = plic.num_contexts
    ffi.priority = ctypes.addressof(plic.priority)
    ffi.pending = ctypes.addressof(plic.pending)
    ffi.level = ctypes.addressof(plic.level)
    ffi.enable = ctypes.addressof(plic.enable)
    ffi.threshold = ctypes.addressof(plic.threshold)
    ffi.claimed = ctypes.addressof(plic.claimed)
    return FfiParts(ffi, kind=FFI_DEV_KIND_PLIC)
