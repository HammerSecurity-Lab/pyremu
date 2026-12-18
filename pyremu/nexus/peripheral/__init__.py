# SPDX-LICENSE-IDENTIFIER: MIT
"""外设的加速执行上下文与编组."""

from __future__ import annotations

from pyremu.nexus.parts import DeviceParts, FfiParts
from pyremu.nexus.peripheral.pci import (
    FFI_DEV_KIND_PCI_ECAM,
    PciEcamInfo,
)
from pyremu.nexus.peripheral.serial import (
    FFI_DEV_KIND_SERIAL,
    SerialPortInfo,
)
from pyremu.nexus.peripheral.spi import (
    FFI_DEV_KIND_SPI,
    SpiMasterInfo,
)
from pyremu.nexus.peripheral.types import (
    DevAddrBase,
    UartInfo,
    VirtIOInfo,
    VirtQueueInfo,
)
from pyremu.nexus.peripheral.uart import (
    build_uart_ffi,
    FFI_DEV_KIND_UART,
)
from pyremu.nexus.peripheral.virtio import (
    build_virtio_ffi,
    FFI_DEV_KIND_VIRTIO,
)
from pyremu.nexus.peripheral.watchdog import (
    build_watchdog_ffi,
    FFI_DEV_KIND_WATCHDOG,
)

__all__ = [
    "build_uart_ffi",
    "build_virtio_ffi",
    "build_watchdog_ffi",
    "DevAddrBase",
    "DeviceParts",
    "FFI_DEV_KIND_PCI_ECAM",
    "FFI_DEV_KIND_SERIAL",
    "FFI_DEV_KIND_SPI",
    "FFI_DEV_KIND_UART",
    "FFI_DEV_KIND_VIRTIO",
    "FFI_DEV_KIND_WATCHDOG",
    "FfiParts",
    "PciEcamInfo",
    "SerialPortInfo",
    "SpiMasterInfo",
    "UartInfo",
    "VirtIOInfo",
    "VirtQueueInfo",
]
