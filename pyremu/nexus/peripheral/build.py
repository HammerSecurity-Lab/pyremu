#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""设备分组的编组: 设备窗口表与设备登记表."""

from __future__ import annotations

import ctypes
from typing import Any

from pyremu.lib import defs_gen
from pyremu.nexus.config import DevAddrRange, DeviceRunConfig
from pyremu.nexus.interrupt.plic import build_plic_ffi
from pyremu.nexus.mem import RomInfo
from pyremu.nexus.parts import DeviceParts, FfiParts
from pyremu.nexus.peripheral.uart import build_uart_ffi
from pyremu.nexus.peripheral.virtio import build_virtio_ffi
from pyremu.nexus.peripheral.watchdog import build_watchdog_ffi


def build_device_windows(
    windows: tuple[DevAddrRange, ...],
    rom: RomInfo | None,
) -> tuple[defs_gen.DevMMIOAddrInfo, Any]:
    """构造设备窗口表, 返回结构与需由调用方持有的窗口数组."""
    ffi = defs_gen.DevMMIOAddrInfo()
    if not windows:
        return ffi, None
    ranges = sorted(windows, key=lambda window: window.base)
    for prev, cur in zip(ranges, ranges[1:]):
        if prev.end > cur.base:
            raise ValueError(
                f"device windows overlap: [{prev.base:#x}, {prev.end:#x}) "
                f"and [{cur.base:#x}, {cur.end:#x})"
            )
    keep = (defs_gen.DevAddrInfo * len(ranges))()
    for i, window in enumerate(ranges):
        attr, data, data_len = 3, 0, 0
        if rom is not None and window.base == rom.base:
            attr |= 4
            data = rom.data or 0
            data_len = rom.size
        keep[i].base = window.base
        keep[i].end = window.end
        keep[i].attr = attr
        keep[i].data = data
        keep[i].data_len = data_len
    ffi.addrs = ctypes.addressof(keep)
    ffi.num = len(ranges)
    return ffi, keep


def build_device_ffi(device: DeviceRunConfig) -> DeviceParts:
    """构造设备分组: 设备窗口表与设备登记表.

    每个设备登记为一项, 内容为类别、上下文地址与 MMIO 基址; 引擎按类别
    构造对应的处理分支, 登记表的结构与设备种类无关.
    """
    ctx = defs_gen.FfiDevicesCtx()
    windows = defs_gen.DevMMIOAddrInfo()
    holds: list[Any] = []
    if device.rom is not None or device.windows:
        windows, keep = build_device_windows(device.windows, device.rom)
        if keep is not None:
            holds.append(keep)
    ctx.dev = ctypes.addressof(windows)

    plic = build_plic_ffi(device.plic)
    plic_addr = ctypes.addressof(plic.ctx) if plic.is_present else 0
    parts: list[FfiParts] = [
        build_uart_ffi(device.uart),
        *(build_virtio_ffi(info, plic_addr) for info in device.virtio),
        plic,
        build_watchdog_ffi(device.watchdog_timeout_ns),
    ]
    for kind, ops in device.extra_ops:
        built = ops.build_ffi(plic_addr)
        if built is None:
            continue
        ctx_addr, base = built
        parts.append(FfiParts(ops.ctx, kind=kind, base=base))

    entries = [
        (ctypes.addressof(part.ctx), part.base, part.kind)
        for part in parts
        if part.is_present
    ]
    if entries:
        table = (defs_gen.FfiDeviceEntry * len(entries))()
        for i, (ctx_addr, base, kind) in enumerate(entries):
            table[i].ctx = ctx_addr
            table[i].base = base
            table[i].kind = kind
        ctx.devices = ctypes.addressof(table)
        holds.append(table)
    ctx.num = len(entries)

    # 窗口表与设备登记表只被 FFI 结构引用, 持有至调用返回.
    return DeviceParts(ctx=ctx, parts=tuple(parts), holds=(windows, *holds))
