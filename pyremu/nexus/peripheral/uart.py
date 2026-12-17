#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""UART 的加速执行上下文与编组."""

from __future__ import annotations

from pyremu.lib import defs_gen
from pyremu.nexus.parts import FfiParts
from pyremu.nexus.peripheral.types import UartInfo

# 引擎侧的设备类别, 与 Rust 的 FFI_DEV_KIND_* 一致.
FFI_DEV_KIND_UART = 1


def build_uart_ffi(uart: UartInfo | None) -> FfiParts:
    # 调用方提供持久上下文时直接复用; 否则只保留基址.
    if uart is None:
        return FfiParts(defs_gen.FfiUartCtx(), kind=FFI_DEV_KIND_UART)
    if uart.ffi is not None:
        return FfiParts(uart.ffi, kind=FFI_DEV_KIND_UART, base=uart.ffi.base)

    ffi = defs_gen.FfiUartCtx()
    ffi.base = uart.base
    return FfiParts(ffi, kind=FFI_DEV_KIND_UART, base=ffi.base)
