# SPDX-LICENSE-IDENTIFIER: MIT
"""从芯片设备树派生平台配置."""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING

from loguru import logger

from pyremu import configs_gen
from pyremu.basic_types import IntPair, StrPair
from pyremu.interrupt.consts import CLINT_SIZE
from pyremu.interrupt.plic import plic_mem_range
from pyremu.peripheral.consts import VIRTIO_MMIO_SIZE
from pyremu.peripheral.virtio.net import default_virtio_net_mac
from pyremu.platform.specs import DEVICE_SPECS, DeviceSpec
from pyremu.platform.types import (
    DeviceKind,
    MmioSlot,
    PeripheralConfig,
    UartConfig,
    UnsupportedDevice,
)

if TYPE_CHECKING:
    from pyremu.platform.types import PlatformParams
    from pyremu.utils.dev_tree.passes.walk_dts import ChipDt, DtRegion

ReservedRanges = list[IntPair]
DeviceSource = StrPair
UnsupportedGroups = dict[DeviceSource, ReservedRanges]


class ChipPeripheralConfig:
    """把芯片设备树转换为外设配置的构造器."""

    def __init__(
        self,
        chip: ChipDt,
        is_aia: bool | None = None,
    ) -> None:
        self._chip = chip
        self._periph = PeripheralConfig()
        self._reserved: ReservedRanges = []
        if is_aia is None:
            is_aia = bool(configs_gen.PYREMU_AIA)
        self._is_aia = is_aia

    @classmethod
    def from_chip(
        cls,
        chip: ChipDt,
        is_aia: bool | None = None,
    ) -> PeripheralConfig:
        """返回由芯片设备树构造的外设配置."""
        return cls(chip, is_aia).build()

    def build(self) -> PeripheralConfig:
        """按设备树填充外设配置并补齐缺失的中断控制器."""
        self._apply_devices()
        self._apply_extra_uarts()
        # 芯片设备树没有关机与复位请求设备的节点.
        self._periph.power_base = 0
        self._apply_chip_net_slots()
        self._place_missing_interrupt_controller(
            DeviceSpec.named("clint"),
            CLINT_SIZE,
        )
        if not self._is_aia:
            self._place_missing_interrupt_controller(
                DeviceSpec.named("plic"),
                plic_mem_range(2 * max(1, self._chip.harts_num)),
            )
        self._apply_unsupported()
        self._warn_unsupported()
        return self._periph

    def _apply_devices(self) -> None:
        for spec in DEVICE_SPECS:
            if spec.chip_source is None:
                continue
            region = self._device_region(spec.chip_source)
            self._periph.set_device_base(
                spec.name,
                0 if region is None else region.base,
            )
            if spec.name == "boot_addr":
                self._periph.boot_addr_size = (
                    0 if region is None else region.size
                )
            if spec.irq_source is not None:
                irq = self._chip_irq(spec.irq_source)
                if irq is not None:
                    self._periph.set_device_irq(spec.name, irq)

    def _apply_extra_uarts(self) -> None:
        """把芯片设备树中首个之外的串口写入附加串口列表."""
        regions = self._chip.periph.extra_uarts
        irqs = self._chip.irq_vec.extra_uarts
        extra: list[UartConfig] = []
        for position, region in enumerate(regions):
            irq = irqs[position] if position < len(irqs) else None
            extra.append(
                UartConfig(
                    base=region.base,
                    irq=0 if irq is None else irq,
                    name=f"uart{position + 1}",
                )
            )
        self._periph.extra_uarts = tuple(extra)

    def _device_region(
        self,
        source: DeviceSource,
    ) -> DtRegion | None:
        """取芯片设备树中该设备对应的区间."""
        host, field = source
        if host == "chip":
            if field != "boot_addr":
                raise KeyError(field)
            return self._chip.boot_addr
        regions = {
            "uart": self._chip.periph.uart,
            "clint": self._chip.periph.clint,
            "plic": self._chip.periph.plic,
            "spi": self._chip.periph.spi,
            "i2c": self._chip.periph.i2c,
            "gpio": self._chip.periph.gpio,
            "crng": self._chip.periph.crng,
            "watchdog": self._chip.periph.watchdog,
            "virtio_blk": self._chip.periph.virtio_blk,
        }
        if field not in regions:
            raise KeyError(field)
        return regions[field]

    def _chip_irq(
        self,
        field: str,
    ) -> int | None:
        irqs = {
            "uart": self._chip.irq_vec.uart,
            "watchdog": self._chip.irq_vec.watchdog,
            "virtio_blk": self._chip.irq_vec.virtio_blk,
        }
        if field not in irqs:
            raise KeyError(field)
        return irqs[field]

    def _place_missing_interrupt_controller(
        self,
        spec: DeviceSpec,
        size: int,
    ) -> None:
        """树中缺失的中断控制器在空闲区间放置, 并把基址写入配置."""
        if self._periph.device_base(spec.name):
            return
        region = self._chip.first_avail_mmio_region(
            size,
            reserved=self._reserved,
        )
        self._reserved.append((region.base, region.end))
        logger.warning(
            "芯片设备树未声明 {} 节点, 已在 {} 处放置模拟的 {}; "
            "如需固定地址, 请在设备树中声明该节点",
            spec.name.upper(),
            region,
            spec.name.upper(),
        )
        self._periph.set_device_base(spec.name, region.base)

    def _apply_chip_net_slots(self) -> None:
        """把芯片设备树中的 virtio 网卡区间与中断源写入槽位."""
        regions = self._chip.periph.virtio_nets
        irqs = self._chip.irq_vec.virtio_nets
        slots = list(self._periph.slots)
        net_indices = [
            index
            for index, slot in enumerate(slots)
            if slot.kind is DeviceKind.VIRTIO_NET
        ]
        for position, index in enumerate(net_indices):
            region = regions[position] if position < len(regions) else None
            irq = irqs[position] if position < len(irqs) else None
            slots[index] = replace(
                slots[index],
                base=0 if region is None else region.base,
                irq=slots[index].irq if irq is None else irq,
            )
        for position in range(len(net_indices), len(regions)):
            irq = irqs[position] if position < len(irqs) else None
            slots.append(
                MmioSlot(
                    name=f"net{position}",
                    kind=DeviceKind.VIRTIO_NET,
                    base=regions[position].base,
                    size=VIRTIO_MMIO_SIZE,
                    irq=0 if irq is None else irq,
                    options=(("mac", default_virtio_net_mac(position)),),
                )
            )
        self._periph.slots = tuple(slots)

    def _apply_unsupported(self) -> None:
        self._periph.unsupported_devices = tuple(
            UnsupportedDevice(
                item.path,
                item.compatible,
                item.region.base,
                item.region.size,
            )
            for item in self._chip.unsupported_devices
        )

    def _warn_unsupported(self) -> None:
        """列出树中声明、但本模拟器未提供模型的设备."""
        devices = self._periph.unsupported_devices
        if not devices:
            return
        grouped: UnsupportedGroups = {}
        for item in devices:
            grouped.setdefault((item.path, item.compatible), []).append(
                (item.base, item.size)
            )
        definitions = [
            f'    {path}: compatible = "{compatible or "-"}"; '
            f"reg = {self._reg_text(regions)};"
            for (path, compatible), regions in grouped.items()
        ]
        logger.warning(
            "芯片设备树中的以下设备 pyremu 未提供模型:\n{}",
            "\n".join(definitions),
        )

    @staticmethod
    def _reg_text(
        regions: ReservedRanges,
    ) -> str:
        """把若干 (基址, 字节数) 写成 DTS 的 reg 属性形式."""
        return ", ".join(f"<0x{base:x} 0x{size:x}>" for base, size in regions)

    @classmethod
    def add_missing_block_device(
        cls,
        periph: PeripheralConfig,
        chip: ChipDt,
        platform: PlatformParams,
    ) -> None:
        """芯片设备树缺少块设备时补充 MMIO 区间与中断源编号."""
        cls(chip)._add_missing_block_device(periph, platform)

    def _add_missing_block_device(
        self,
        periph: PeripheralConfig,
        platform: PlatformParams,
    ) -> None:
        if periph.virtio_blk_base:
            return
        if not periph.plic_base and not periph.imsic_m_base:
            raise ValueError("没有可用于补充块设备中断的中断控制器")
        reserved = [(platform.ram.base_addr, platform.ram.end)]
        if platform.rom.base_addr and platform.rom.size:
            reserved.append((platform.rom.base_addr, platform.rom.end))
        if periph.clint_base:
            reserved.append((periph.clint_base, periph.clint_base + CLINT_SIZE))
        if periph.plic_base:
            contexts = 2 * max(1, platform.harts_num)
            reserved.append(
                (
                    periph.plic_base,
                    periph.plic_base + plic_mem_range(contexts),
                )
            )
        region = self._chip.first_avail_mmio_region(
            VIRTIO_MMIO_SIZE,
            reserved=reserved,
        )
        periph.virtio_blk_base = region.base
        periph.virtio_blk_irq = self._chip.first_free_irq_source()


__all__ = ["ChipPeripheralConfig"]
