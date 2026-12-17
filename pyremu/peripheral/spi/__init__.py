# SPDX-LICENSE-IDENTIFIER: MIT
"""SPI 控制器与从设备模型."""

from pyremu.peripheral.spi.master import SpiMaster, SpiSlave
from pyremu.peripheral.spi.simple import SPI

__all__ = ["SPI", "SpiMaster", "SpiSlave"]
