# SPDX-LICENSE-IDENTIFIER: MIT
"""设备树构建共享的数据类型、上下文与写入原语."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from pyremu.basic_types import IntPair
from pyremu.platform import PlatformConfig

if TYPE_CHECKING:
    from pyremu.interrupt.aplic import APLIC
    from pyremu.interrupt.imsic import IMSIC
    from pyremu.interrupt.plic import PLIC
    from pyremu.peripheral import (
        CRNG,
        GPIO,
        I2C,
        SPI,
        VirtIONet,
    )
    from pyremu.peripheral.power_ctrl import PowerCtrl
    from pyremu.peripheral.watchdog import HartWatchdog
    from pyremu.platform import MmioSlot
    from pyremu.utils.dev_tree.dtb.writer import DtbWriter
    from pyremu.utils.dev_tree.passes.pyremu.peripheral.uart import UartPort

    UartPorts = tuple[UartPort, ...]
    VirtioBlkRanges = tuple[IntPair, ...]
    VirtioNetSlot = tuple[MmioSlot, VirtIONet]
    VirtioNetSlots = tuple[VirtioNetSlot, ...]
    MmioSlots = tuple[MmioSlot, ...]


@dataclass
class Initrd:
    """已加载的 initramfs 物理内存范围 (供 DTB /chosen 使用).

    start/end 为物理地址; Linux 读取 /chosen/linux,initrd-start 与
    linux,initrd-end 后将该区间的 cpio[.gz] 解包为 rootfs。
    """

    start: int
    end: int

    @property
    def size(self) -> int:
        return self.end - self.start


@dataclass(slots=True)
class DefaultDtbDev:
    """构建设备树时使用的设备实例集合; 未给出的成员对应的节点省略."""

    uarts: UartPorts = ()
    spi: SPI | None = None
    i2c_gen: I2C | None = None
    gpio: GPIO | None = None
    virtio_blks: VirtioBlkRanges = ()
    virtio_nets: VirtioNetSlots = ()
    watchdog: HartWatchdog | None = None
    crng: CRNG | None = None
    power_ctrl: PowerCtrl | None = None
    plic: PLIC | None = None
    imsic: IMSIC | None = None
    aplic_s: APLIC | None = None
    model_devices: MmioSlots = ()


@dataclass(slots=True)
class BuildContext:
    """各节点生成器共享的配置、设备与写入器."""

    cfg: PlatformConfig
    devices: DefaultDtbDev
    is_aia: bool
    writer: DtbWriter
