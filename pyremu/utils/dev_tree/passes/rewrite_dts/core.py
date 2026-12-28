# SPDX-LICENSE-IDENTIFIER: MIT
"""芯片设备树的回写: 把芯片树改写为交付给受调试程序的 DTB."""

from __future__ import annotations

from collections.abc import Callable, Sequence

from pyfdt.pyfdt import FdtNode, FdtPropertyWords

from pyremu.basic_types import IntPair
from pyremu.utils.dev_tree.dtb.fdt_node import (
    cells_for,
    cells_of_node,
    decode_cells,
    DEFAULT_ADDR_CELLS,
    DEFAULT_SIZE_CELLS,
    encode_cells,
    node_property,
    reg_words,
    set_property,
)
from pyremu.utils.dev_tree.dtb.serialize import serialize_dtb
from pyremu.utils.dev_tree.dts import Node
from pyremu.utils.dev_tree.passes.rewrite_dts.cpus import CpuRewriter
from pyremu.utils.dev_tree.passes.rewrite_dts.devices import DeviceRewriter
from pyremu.utils.dev_tree.passes.rewrite_dts.memory import MemoryRewriter
from pyremu.utils.dev_tree.passes.rewrite_dts.types import DeliveredTree
from pyremu.utils.dev_tree.passes.walk_dts import ChipDt, DtRegion


class ChipTreeRewriter:
    """以芯片设备树为底写入模拟器装配事实并输出 DTB."""

    def __init__(
        self,
        chip: ChipDt,
        delivered: DeliveredTree | None,
        report: Callable[[str], None] | None = None,
    ) -> None:
        self._delivered = delivered or DeliveredTree()
        self._report = report
        self._root = self._to_fdt_node(chip.tree.root)
        self._memory = MemoryRewriter(self._root)
        self._cpus = CpuRewriter(self._root)
        self._devices = DeviceRewriter(self._root)

    @staticmethod
    def _to_fdt_node(node: Node) -> FdtNode:
        out = FdtNode(node.name)
        for prop in node.props.values():
            out.add_raw_attribute(prop.name, prop.value)
        for child in node.nodes.values():
            out.append(ChipTreeRewriter._to_fdt_node(child))
        return out

    @staticmethod
    def _needed_cells(
        ram: DtRegion | None,
        reserved_ranges: Sequence[IntPair],
    ) -> IntPair:
        need_addr = 1
        need_size = 1
        values = list(reserved_ranges)
        if ram is not None:
            values.append((ram.base, ram.size))
        for base, size in values:
            need_addr = max(need_addr, cells_for(base))
            need_size = max(need_size, cells_for(size))
        return need_addr, need_size

    @staticmethod
    def _rewrite_child_reg(
        node: FdtNode,
        addr_cells: int,
        size_cells: int,
        new_addr: int,
        new_size: int,
    ) -> None:
        prop = node_property(node, "reg")
        if not isinstance(prop, FdtPropertyWords):
            return
        step = addr_cells + size_cells
        if len(prop.words) % step:
            raise ValueError(
                f"{node.get_name()} 的 reg 长度不是 {step} 个单元格的整数倍"
            )
        words: list[int] = []
        for start in range(0, len(prop.words), step):
            base = decode_cells(prop.words[start : start + addr_cells])
            size = decode_cells(prop.words[start + addr_cells : start + step])
            words.extend(reg_words(base, size, new_addr, new_size))
        set_property(node, FdtPropertyWords("reg", words))

    @staticmethod
    def _rewrite_child_ranges(
        node: FdtNode,
        parent_addr_cells: int,
        new_parent_addr: int,
    ) -> None:
        prop = node_property(node, "ranges")
        if not isinstance(prop, FdtPropertyWords):
            return
        child_addr = cells_of_node(node, "#address-cells", DEFAULT_ADDR_CELLS)
        child_size = cells_of_node(node, "#size-cells", DEFAULT_SIZE_CELLS)
        step = parent_addr_cells + child_addr + child_size
        if len(prop.words) % step:
            raise ValueError(
                f"{node.get_name()} 的 ranges 长度不是 {step} 个单元格的整数倍"
            )
        words: list[int] = []
        for start in range(0, len(prop.words), step):
            parent = decode_cells(prop.words[start : start + parent_addr_cells])
            words.extend(encode_cells(parent, new_parent_addr))
            words.extend(prop.words[start + parent_addr_cells : start + step])
        set_property(node, FdtPropertyWords("ranges", words))

    def _rewrite_root_cells(
        self,
        addr_cells: int,
        size_cells: int,
        new_addr: int,
        new_size: int,
    ) -> None:
        for sub in self._root.subdata:
            if not isinstance(sub, FdtNode):
                continue
            self._rewrite_child_reg(
                sub, addr_cells, size_cells, new_addr, new_size
            )
            self._rewrite_child_ranges(sub, addr_cells, new_addr)
        set_property(self._root, FdtPropertyWords("#address-cells", [new_addr]))
        set_property(self._root, FdtPropertyWords("#size-cells", [new_size]))

    def _emit_report(self, message: str) -> None:
        if self._report is not None:
            self._report(message)

    def rewrite(self) -> bytes:
        """把已解析的树回写为 DTB blob."""
        root = self._root
        delivered = self._delivered
        addr_cells = cells_of_node(root, "#address-cells", DEFAULT_ADDR_CELLS)
        size_cells = cells_of_node(root, "#size-cells", DEFAULT_SIZE_CELLS)
        need_addr, need_size = self._needed_cells(
            delivered.ram, delivered.reserved_ranges
        )
        if need_addr > addr_cells or need_size > size_cells:
            new_addr = max(addr_cells, need_addr)
            new_size = max(size_cells, need_size)
            self._rewrite_root_cells(addr_cells, size_cells, new_addr, new_size)
            addr_cells, size_cells = new_addr, new_size
        if delivered.ram is not None:
            self._memory.rewrite_memory(delivered.ram, addr_cells, size_cells)
        if delivered.harts_num is not None:
            for message in self._cpus.rewrite_cpus(delivered.harts_num):
                self._emit_report(message)
            for message in self._cpus.rewrite_intc_hart_lists(
                delivered.harts_num
            ):
                self._emit_report(message)
        if delivered.reserved_ranges:
            self._memory.add_reserved_memory(
                delivered.reserved_ranges, addr_cells, size_cells
            )
        if delivered.bootargs is not None or delivered.initrd is not None:
            self._memory.rewrite_chosen(delivered.bootargs, delivered.initrd)
        for device in delivered.devices:
            self._devices.add_device(device)
        return serialize_dtb(root)


def chip_dt_to_dtb(
    chip: ChipDt,
    delivered: DeliveredTree | None = None,
    report: Callable[[str], None] | None = None,
) -> bytes:
    """把已解析的树回写为 DTB blob, 供受调试程序读取."""
    return ChipTreeRewriter(chip, delivered, report).rewrite()
