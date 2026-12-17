#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""宿主侧执行看门狗的加速执行编组."""

from __future__ import annotations

from pyremu.lib import defs_gen
from pyremu.nexus.parts import FfiParts
from pyremu.utils.mask import mask64

# 引擎侧的设备类别, 与 Rust 的 FFI_DEV_KIND_* 一致.
FFI_DEV_KIND_WATCHDOG = 4


def build_watchdog_ffi(timeout_ns: int) -> FfiParts:
    """时钟源超时时间的 FFI 结构与"是否提供"标志; 0 表示禁用, 不传指针."""
    ffi = defs_gen.FfiWatchdogCtx()
    if not timeout_ns:
        return FfiParts(ffi, is_present=False, kind=FFI_DEV_KIND_WATCHDOG)
    ffi.timeout_ns = mask64(int(timeout_ns))
    return FfiParts(ffi, kind=FFI_DEV_KIND_WATCHDOG)
