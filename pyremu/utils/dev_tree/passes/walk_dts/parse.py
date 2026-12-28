# SPDX-LICENSE-IDENTIFIER: MIT
"""芯片设备树解析: 把 DTS 解析结果提取为 ChipDt."""

from __future__ import annotations

from dataclasses import fields
from pathlib import Path

from pyremu import configs_gen
from pyremu.basic_types import IntPair
from pyremu.utils.dev_tree.dts import (
    DT,
    parse_dts_file,
    parse_dts_text,
)
from pyremu.utils.dev_tree.dts.props import (
    cells_of,
    first_cell,
    node_named,
    strings_of,
)
from pyremu.utils.dev_tree.passes.walk_dts.model import ChipDt
from pyremu.utils.dev_tree.passes.walk_dts.tree import (
    COMPAT_CLINT,
    COMPAT_CRNG,
    COMPAT_GPIO,
    COMPAT_I2C,
    COMPAT_PLIC,
    COMPAT_ROM,
    COMPAT_SPI,
    COMPAT_UART,
    COMPAT_WATCHDOG,
    cpu_nodes,
    first_irq,
    first_region,
    is_virtio,
    NODE_BOOT_ADDR,
    region_at,
    regions_of,
    timebase_freq,
    virtio_irqs,
)
from pyremu.utils.dev_tree.passes.walk_dts.types import (
    ChipIrq,
    ChipPeriph,
    DtRegion,
    DtUnsupportedDevice,
)


class ChipTreeParser:
    """从已解析的 DTS 树提取芯片平台参数."""

    def __init__(self, tree: DT) -> None:
        self._tree = tree
        self._nodes = list(tree.node_iter())
        self._cpus = node_named(self._nodes, "cpus")
        self._cpu_nodes = (
            cpu_nodes(self._cpus) if self._cpus is not None else []
        )

    def parse(self) -> ChipDt:
        """遍历整棵树, 填入各字段."""
        nodes = self._nodes
        virtio_nodes = [node for node in nodes if is_virtio(node)]
        virtio = [
            region for node in virtio_nodes for region in regions_of(node)
        ]
        virtio_irqs_list = virtio_irqs(virtio_nodes)
        uart_regions: list[DtRegion] = []
        uart_irqs: list[int | None] = []
        for node in nodes:
            found = regions_of(node, COMPAT_UART)
            if not found:
                continue
            uart_regions.append(found[0])
            uart_irqs.append(first_cell(node, "interrupts"))
        chip = ChipDt(
            tree=self._tree,
            harts_num=len(self._cpu_nodes),
            periph=ChipPeriph(
                uart=uart_regions[0] if uart_regions else None,
                extra_uarts=tuple(uart_regions[1:]),
                clint=first_region(nodes, compatibles=COMPAT_CLINT),
                plic=first_region(nodes, compatibles=COMPAT_PLIC),
                spi=first_region(nodes, compatibles=COMPAT_SPI),
                i2c=first_region(nodes, compatibles=COMPAT_I2C),
                gpio=first_region(nodes, compatibles=COMPAT_GPIO),
                crng=first_region(nodes, compatibles=COMPAT_CRNG),
                watchdog=first_region(nodes, compatibles=COMPAT_WATCHDOG),
                virtio_blk=region_at(virtio, 0),
                virtio_nets=tuple(virtio[1:]),
            ),
            irq_vec=ChipIrq(
                uart=uart_irqs[0] if uart_irqs else None,
                extra_uarts=tuple(uart_irqs[1:]),
                watchdog=first_irq(nodes, compatibles=COMPAT_WATCHDOG),
                virtio_blk=region_at(virtio_irqs_list, 0),
                virtio_nets=tuple(virtio_irqs_list[1:]),
            ),
            ram=first_region(nodes, device_type="memory"),
            rom=first_region(nodes, compatibles=COMPAT_ROM),
            boot_addr=first_region(nodes, name=NODE_BOOT_ADDR),
            timebase_freq=timebase_freq(self._cpus, self._cpu_nodes),
        )
        chip.unsupported_devices = self._unsupported_devices(chip)
        if chip.ram is None:
            chip.ram = DtRegion(configs_gen.RAM_BASE, configs_gen.RAM_SIZE)
        if chip.rom is None:
            chip.rom = DtRegion(configs_gen.ROM_BASE, configs_gen.ROM_SIZE)
        if not self._cpu_nodes:
            return chip
        for hid, node in enumerate(self._cpu_nodes):
            pmp = cells_of(node, "riscv,pmpregions")
            if pmp:
                chip.per_hart.setdefault("riscv,pmpregions", {})[hid] = pmp[0]
            for name in ("riscv,isa", "riscv,isa-extensions"):
                values = strings_of(node, name)
                if values:
                    chip.per_hart.setdefault(name, {})[hid] = " ".join(
                        str(value) for value in values
                    )
        pmp_counts = chip.per_hart.get("riscv,pmpregions", {})
        if pmp_counts:
            chip.pmp_entries = max(pmp_counts.values())
        chip.isa = chip.per_hart.get("riscv,isa", {}).get(0)
        chip.isa_extensions = chip.per_hart.get("riscv,isa-extensions", {}).get(
            0
        )
        return chip

    def _unsupported_devices(self, chip: ChipDt) -> list[DtUnsupportedDevice]:
        """树中声明、但未被平台参数认领的设备区间."""
        claimed: set[IntPair] = set()
        known: list[DtRegion | None] = [chip.ram, chip.rom, chip.boot_addr]
        periph = chip.periph.__dict__
        for spec in fields(chip.periph):
            value = periph[spec.name]
            if isinstance(value, tuple):
                known.extend(value)
            else:
                known.append(value)
        for region in known:
            if region is not None:
                claimed.add((region.base, region.size))
        out: list[DtUnsupportedDevice] = []
        for node in self._nodes:
            path = node.path
            if path == "/" or path.startswith(("/cpus", "/reserved-memory")):
                continue
            if "memory" in strings_of(node, "device_type"):
                continue
            compatible = ", ".join(strings_of(node, "compatible"))
            for region in regions_of(node):
                if (region.base, region.size) in claimed:
                    continue
                out.append(DtUnsupportedDevice(path, compatible, region))
        return out


def parse_chip_dts(path: str | Path) -> ChipDt:
    """读取并解析 DTS 源文件."""
    return ChipTreeParser(parse_dts_file(path)).parse()


def parse_chip_dts_text(text: str) -> ChipDt:
    """解析 DTS 源文本."""
    return ChipTreeParser(parse_dts_text(text)).parse()
