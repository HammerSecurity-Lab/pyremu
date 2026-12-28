# SPDX-LICENSE-IDENTIFIER: MIT
"""芯片设备树的平台参数模型."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from pyremu.basic_types import IntPair
from pyremu.utils.dev_tree.dts import DT
from pyremu.utils.dev_tree.dts.props import cells_of, is_enabled
from pyremu.utils.dev_tree.passes.walk_dts.tree import regions_of
from pyremu.utils.dev_tree.passes.walk_dts.types import (
    ChipIrq,
    ChipPeriph,
    DtDeviceNode,
    DtDeviceRequest,
    DtRegion,
    DtUnsupportedDevice,
)

# 本平台实例化的 PLIC 有 128 个中断源, 可用编号为 1 至 127.
_MAX_IRQ_SOURCE = 128

# 补充的地址区间按 4 KiB 对齐.
_MMIO_ALIGN = 0x1000


@dataclass
class ChipDt:
    """从芯片设备树读出的平台参数; 主存与引导只读存储器取树中声明或 mk/ 默认值,
    其余项树中没有时取 None."""

    tree: DT
    harts_num: int
    periph: ChipPeriph
    irq_vec: ChipIrq
    ram: DtRegion | None = None
    rom: DtRegion | None = None
    boot_addr: DtRegion | None = None
    timebase_freq: int | None = None
    pmp_entries: int | None = None
    isa: str | None = None
    isa_extensions: str | None = None
    per_hart: dict[str, dict[int, int | str]] = field(default_factory=dict)
    unsupported_devices: list[DtUnsupportedDevice] = field(default_factory=list)

    def differing_attrs(self) -> dict[str, dict[int, int | str]]:
        """在 hart 之间取值不一致的属性, 按属性名给出各 hart 的取值."""
        return {
            name: dict(values)
            for name, values in self.per_hart.items()
            if len(set(values.values())) > 1
        }

    def regions(self) -> list[DtRegion]:
        """树中全部有效节点声明的 reg 区间."""
        out: list[DtRegion] = []
        for node in self.tree.node_iter():
            if is_enabled(node):
                out.extend(regions_of(node))
        return out

    def first_free_irq_source(self, start: int = 1) -> int:
        """返回不小于 start 且树中节点未声明的最小中断源编号.

        Raises:
            ValueError: 可用的中断源编号都已被声明.
        """
        used: set[int] = set()
        for node in self.tree.node_iter():
            cells = cells_of(node, "interrupts")
            if cells:
                used.update(cells)
        irq = max(start, 1)
        while irq in used:
            irq += 1
        if irq >= _MAX_IRQ_SOURCE:
            raise ValueError("芯片设备树已声明全部可用的中断源编号")
        return irq

    def first_avail_mmio_region(
        self,
        size: int,
        start: int = 0,
        reserved: Sequence[IntPair] = (),
    ) -> DtRegion:
        """返回不小于 start 且与树中区间、reserved 都不重叠的一段 MMIO 区间."""
        occupied = [(region.base, region.end) for region in self.regions()]
        occupied.extend(reserved)
        base = max(start, _MMIO_ALIGN)
        while True:
            end = base + size
            for low, high in occupied:
                if low < end and base < high:
                    base = (high + _MMIO_ALIGN - 1) & ~(_MMIO_ALIGN - 1)
                    break
            else:
                return DtRegion(base, size)

    def place_device(
        self,
        request: DtDeviceRequest,
        reserved: Sequence[IntPair] = (),
    ) -> DtDeviceNode:
        """为树中没有声明的设备给出补充节点的区间与中断源编号."""
        if self.periph.plic is None:
            raise ValueError(
                f"芯片设备树中没有 PLIC 节点, 无法为 {request.name} 声明中断"
            )
        region = self.first_avail_mmio_region(request.size, reserved=reserved)
        return request.placed(region, self.first_free_irq_source())
