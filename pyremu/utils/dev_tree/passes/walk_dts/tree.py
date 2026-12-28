# SPDX-LICENSE-IDENTIFIER: MIT
"""芯片设备树节点查询."""

from __future__ import annotations

from pyremu.basic_types import StrValues
from pyremu.utils.dev_tree.dtb.fdt_node import (
    decode_cells,
    DEFAULT_ADDR_CELLS,
    DEFAULT_SIZE_CELLS,
)
from pyremu.utils.dev_tree.dts import Node
from pyremu.utils.dev_tree.dts.props import (
    base_name,
    cell_count,
    cells_of,
    first_cell,
    has_compat,
    is_enabled,
    strings_of,
)
from pyremu.utils.dev_tree.passes.walk_dts.types import DtRegion

# 同一类设备在各类芯片上的 compatible 写法不止一种, 命中任一即按该类认领.
COMPAT_UART = ("sifive,uart0", "ns16550a", "snps,dw-apb-uart")
COMPAT_CLINT = ("riscv,clint0", "sifive,clint0")
# 回写时也要按该取值查找 PLIC 节点.
COMPAT_PLIC = ("riscv,plic0", "sifive,plic-1.0.0")
COMPAT_ROM = ("sifive,rom0",)
COMPAT_CRNG = ("pyremu,crng",)
COMPAT_SPI = ("pyremu,spi0",)
COMPAT_I2C = ("pyremu,i2c0",)
COMPAT_GPIO = ("pyremu,gpio0",)
COMPAT_WATCHDOG = ("pyremu,hart-watchdog-1.0",)
COMPAT_VIRTIO = ("virtio,mmio",)

# 启动地址寄存器不带 compatible, 按节点名称认领.
NODE_BOOT_ADDR = "boot-address-reg"


def regions_of(
    node: Node,
    compatibles: StrValues = (),
) -> list[DtRegion]:
    """按父节点的 #address-cells 与 #size-cells 把 reg 属性分成若干区间.

    给出 compatibles 时, 节点须为有效节点且 compatible 命中其一, 否则返回空列表.
    """
    if compatibles and (
        not is_enabled(node) or not has_compat(node, compatibles)
    ):
        return []
    cells = cells_of(node, "reg")
    if not cells:
        return []
    addr_cells = cell_count(node.parent, "#address-cells", DEFAULT_ADDR_CELLS)
    size_cells = cell_count(node.parent, "#size-cells", DEFAULT_SIZE_CELLS)
    step = addr_cells + size_cells
    return [
        DtRegion(
            decode_cells(cells[start : start + addr_cells]),
            decode_cells(cells[start + addr_cells : start + step]),
        )
        for start in range(0, len(cells) - step + 1, step)
    ]


def is_virtio(node: Node) -> bool:
    """节点有效且 compatible 声明为 virtio-mmio 设备."""
    return is_enabled(node) and has_compat(node, COMPAT_VIRTIO)


def region_at(
    regions: list[DtRegion],
    index: int,
) -> DtRegion | None:
    """按序号取一段区间, 序号越界时返回 None."""
    if index < len(regions):
        return regions[index]
    return None


def virtio_irqs(nodes: list[Node]) -> list[int | None]:
    """virtio-mmio 节点的中断源编号, 按区间展开的顺序逐项给出.

    节点声明多段 reg 时, 其编号在列表中重复出现, 与 regions_of 展开的区间
    一一对应.
    """
    irqs: list[int | None] = []
    for node in nodes:
        irq = first_cell(node, "interrupts")
        irqs.extend(irq for _ in regions_of(node))
    return irqs


def first_region(
    nodes: list[Node],
    compatibles: StrValues = (),
    name: str | None = None,
    device_type: str | None = None,
) -> DtRegion | None:
    """取第一个有效且命中给定条件的节点的第一段区间.

    条件取 compatible 交集、节点名与 device_type 三者之一, 同时给出时须全部命中.
    """
    for node in nodes:
        if matches(node, compatibles, name, device_type):
            return regions_of(node)[0]
    return None


def first_irq(
    nodes: list[Node],
    compatibles: StrValues = (),
    name: str | None = None,
    device_type: str | None = None,
) -> int | None:
    """取第一个有效且命中给定条件的节点声明的中断源编号."""
    for node in nodes:
        if matches(node, compatibles, name, device_type):
            return first_cell(node, "interrupts")
    return None


def matches(
    node: Node,
    compatibles: StrValues,
    name: str | None,
    device_type: str | None,
) -> bool:
    """节点有效、命中给定条件且声明了 reg."""
    if (
        not is_enabled(node)
        or compatibles
        and not has_compat(node, compatibles)
    ):
        return False
    if name is not None and base_name(node) != name:
        return False
    if device_type is not None and device_type not in strings_of(
        node, "device_type"
    ):
        return False
    return bool(regions_of(node))


def cpu_nodes(cpus: Node) -> list[Node]:
    """取 cpus 节点下有效的 cpu 子节点."""
    return [
        child
        for child in cpus.nodes.values()
        if base_name(child) == "cpu" and is_enabled(child)
    ]


def timebase_freq(
    cpus: Node | None,
    nodes: list[Node],
) -> int | None:
    """取 /cpus 的 timebase-frequency, 缺失时取第一个 cpu 子节点的同名属性."""
    if cpus is not None:
        value = first_cell(cpus, "timebase-frequency")
        if value is not None:
            return value
    if nodes:
        return first_cell(nodes[0], "timebase-frequency")
    return None
