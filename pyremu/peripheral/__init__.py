#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""
内存映射外设 (MMIO Peripherals).

每个外设实现 memory.bus.Device 接口, 通过 Emulator 注册到 Bus
并在设备树中描述, 供固件通过 FDT 发现和配置.

设备:
- UART  : SiFive 风格 NS16550A 串口
- SerialPortUART : 与宿主侧字节流对端相连的串口
- SPI   : 主模式 SPI 控制器
- I2C   : 主模式 I2C 控制器
- GPIO  : 双向通用 I/O 控制器
- VirtIOBlock : virtio-blk 块设备
- VirtIONet   : virtio-net 网络设备
- PciHostBridge : PCIe ECAM 主机桥
- PowerCtrl   : 关机与复位请求设备
"""

from pyremu.peripheral.boot_addr import BootAddrReg
from pyremu.peripheral.crng import CRNG
from pyremu.peripheral.gpio import GPIO
from pyremu.peripheral.i2c import I2C
from pyremu.peripheral.link import LinkClientBackend
from pyremu.peripheral.pci import (
    PciBdf,
    PciBridgeConfig,
    PciHostBridge,
)
from pyremu.peripheral.power_ctrl import PowerCtrl, PowerRequest
from pyremu.peripheral.spi import SPI, SpiMaster, SpiSlave
from pyremu.peripheral.spi.at86rf230 import At86rf230
from pyremu.peripheral.uart import SerialPortUART, UART
from pyremu.peripheral.virtio import VirtIOBlock, VirtIONet

__all__ = [
    "UART",
    "SerialPortUART",
    "SPI",
    "SpiMaster",
    "SpiSlave",
    "At86rf230",
    "LinkClientBackend",
    "I2C",
    "GPIO",
    "VirtIOBlock",
    "VirtIONet",
    "PciBdf",
    "PciBridgeConfig",
    "PciHostBridge",
    "CRNG",
    "BootAddrReg",
    "PowerCtrl",
    "PowerRequest",
]
