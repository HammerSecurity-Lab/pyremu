# SPDX-LICENSE-IDENTIFIER: MIT
"""从芯片设备树派生平台配置."""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING

from loguru import logger

from pyremu import configs_gen
from pyremu.interrupt.consts import CLINT_SIZE
from pyremu.interrupt.plic import plic_mem_range
from pyremu.peripheral.consts import VIRTIO_MMIO_SIZE
from pyremu.peripheral.virtio.net import default_virtio_net_mac
from pyremu.platform.specs import DEVICE_SPECS, DeviceSpec, spec_named
from pyremu.platform.types import (
    MmioSlot,
    PeripheralConfig,
    UnsupportedDevice,
)

if TYPE_CHECKING:
    from pyremu.platform.types import PlatformParams
    from pyremu.utils.dev_tree.passes.walk_dts import ChipDt, DtRegion


def _device_region(
    chip: ChipDt,
    source: tuple[str, str],
) -> DtRegion | None:
    """取芯片设备树中该设备对应的区间."""
    host, field = source
    if host == "chip":
        return getattr(chip, field)
    return getattr(chip.periph, field)


def _place_missing_interrupt_controller(
    chip: ChipDt,
    periph: PeripheralConfig,
    spec: DeviceSpec,
    size: int,
    reserved: list[tuple[int, int]],
) -> None:
    """树中缺失的中断控制器在空闲区间放置, 并把基址写入配置."""
    if getattr(periph, f"{spec.name}_base"):
        return
    region = chip.first_avail_mmio_region(size, reserved=reserved)
    reserved.append((region.base, region.end))
    logger.warning(
        "芯片设备树未声明 {} 节点, 已在 {} 处放置模拟的 {}; "
        "如需固定地址, 请在设备树中声明该节点",
        spec.name.upper(),
        region,
        spec.name.upper(),
    )
    setattr(periph, f"{spec.name}_base", region.base)


def _warn_unsupported(
    periph: PeripheralConfig,
) -> None:
    """列出树中声明、但本模拟器未提供模型的设备."""
    if not periph.unsupported_devices:
        return
    grouped: dict[tuple[str, str], list[tuple[int, int]]] = {}
    for item in periph.unsupported_devices:
        grouped.setdefault((item.path, item.compatible), []).append(
            (item.base, item.size)
        )
    definitions = [
        f'    {path}: compatible = "{compatible or "-"}"; '
        f"reg = {_reg_text(regions)};"
        for (path, compatible), regions in grouped.items()
    ]
    logger.warning(
        "芯片设备树中的以下设备 pyremu 未提供模型:\n{}",
        "\n".join(definitions),
    )


def _reg_text(
    regions: list[tuple[int, int]],
) -> str:
    """把若干 (基址, 字节数) 写成 DTS 的 reg 属性形式."""
    return ", ".join(f"<0x{base:x} 0x{size:x}>" for base, size in regions)


def _apply_chip_net_slots(
    periph: PeripheralConfig,
    chip: ChipDt,
) -> None:
    """把芯片设备树中的 virtio 网卡区间与中断源写入槽位.

    槽位的中断域与设备树曝光方式取平台默认值, 树中只提供区间与中断源编号.
    树中的网卡实例多于默认槽位时按同一方式追加; 其它种类的槽位保持不变.
    """
    regions = chip.periph.virtio_nets
    irqs = chip.irq_vec.virtio_nets
    slots = list(periph.slots)
    net_indices = [
        index for index, slot in enumerate(slots) if slot.kind == "virtio_net"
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
                kind="virtio_net",
                base=regions[position].base,
                size=VIRTIO_MMIO_SIZE,
                irq=0 if irq is None else irq,
                options=(("mac", default_virtio_net_mac(position)),),
            )
        )
    periph.slots = tuple(slots)


def periph_from_chip(
    chip: ChipDt,
    is_aia: bool | None = None,
) -> PeripheralConfig:
    """把芯片设备树中的外设区间与中断源编号填入外设配置.

    树中没有的节点置 0, 即不注册该设备; 节点声明了 interrupts 时中断源编号取树中
    的取值, 未声明时取平台默认值. 树中没有 CLINT 节点, 或非 AIA 模式下没有 PLIC
    节点时, 在树中未被占用的地址区间里选取一段放置模拟的中断控制器, 并给出警告.
    AIA 模式不放置 PLIC, 外部中断经 IMSIC 与 APLIC 投递.
    """
    if is_aia is None:
        is_aia = bool(configs_gen.PYREMU_AIA)
    periph = PeripheralConfig()
    for spec in DEVICE_SPECS:
        if spec.chip_source is None:
            continue
        region = _device_region(chip, spec.chip_source)
        setattr(
            periph,
            f"{spec.name}_base",
            0 if region is None else region.base,
        )
        if spec.name == "boot_addr":
            periph.boot_addr_size = 0 if region is None else region.size
        if spec.irq_source is not None:
            irq = getattr(chip.irq_vec, spec.irq_source)
            if irq is not None:
                setattr(periph, f"{spec.name}_irq", irq)
    # 芯片设备树没有关机与复位请求设备的节点.
    periph.power_base = 0
    _apply_chip_net_slots(periph, chip)
    reserved: list[tuple[int, int]] = []
    _place_missing_interrupt_controller(
        chip, periph, spec_named("clint"), CLINT_SIZE, reserved
    )
    if not is_aia:
        _place_missing_interrupt_controller(
            chip,
            periph,
            spec_named("plic"),
            plic_mem_range(2 * max(1, chip.harts_num)),
            reserved,
        )
    periph.unsupported_devices = tuple(
        UnsupportedDevice(
            item.path,
            item.compatible,
            item.region.base,
            item.region.size,
        )
        for item in chip.unsupported_devices
    )
    _warn_unsupported(periph)
    return periph


def add_missing_block_device(
    periph: PeripheralConfig,
    chip: ChipDt,
    platform: PlatformParams,
) -> None:
    """芯片设备树缺少块设备时补充 MMIO 区间与中断源编号.

    树中已声明该设备时按树, 不改动. 否则取树中第一段可用区间与最小的空闲中断
    源编号, 并避开主存、引导只读存储器与配置中的中断控制器.

    Raises:
        ValueError: 配置中没有中断控制器, 或没有可用的区间与中断源编号.
    """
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
            (periph.plic_base, periph.plic_base + plic_mem_range(contexts))
        )
    region = chip.first_avail_mmio_region(VIRTIO_MMIO_SIZE, reserved=reserved)
    periph.virtio_blk_base = region.base
    periph.virtio_blk_irq = chip.first_free_irq_source()
