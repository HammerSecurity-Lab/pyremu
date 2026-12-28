#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""加速执行的设备分组配置: 全部中断控制器与外设共用的编组产物."""

from __future__ import annotations

from dataclasses import dataclass

from pyremu.nexus.interrupt.plic import PlicInfo
from pyremu.nexus.mem import RomInfo
from pyremu.nexus.parts import NativeDeviceOps
from pyremu.nexus.peripheral.types import UartInfo, VirtIOInfo

DevAddrRanges = tuple["DevAddrRange", ...]
NativeDeviceOpsList = tuple[NativeDeviceOps, ...]
VirtIOInfos = tuple[VirtIOInfo, ...]


@dataclass(slots=True)
class DevAddrRange:
    """设备在 MMIO 空间中的一个地址区间."""

    base: int
    end: int


@dataclass(slots=True)
class DeviceRunConfig:
    """设备分组: 设备窗口、引导只读存储器、UART、virtio、PLIC 与看门狗超时."""

    windows: DevAddrRanges = ()
    rom: RomInfo | None = None
    uart: UartInfo | None = None
    # 按登记顺序补充的设备: 每项自行给出类别、上下文与导出的 FFI 接口.
    native_ops: NativeDeviceOpsList = ()
    virtio: VirtIOInfos = ()
    plic: PlicInfo | None = None
    watchdog_timeout_ns: int = 0  # 时钟源超时时间 (纳秒); 0 = 禁用
