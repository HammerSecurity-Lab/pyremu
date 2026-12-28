# SPDX-LICENSE-IDENTIFIER: MIT
"""交付设备树的内存、保留区间与 /chosen 改写."""

from __future__ import annotations

from collections.abc import Sequence
import struct

from pyfdt.pyfdt import (
    FdtNode,
    FdtPropertyBytes,
    FdtPropertyStrings,
    FdtPropertyWords,
)

from pyremu.basic_types import IntPair
from pyremu.crypto import secure_bytes
from pyremu.utils.dev_tree.dtb.fdt_node import (
    cells_of_node,
    child_node,
    DEFAULT_ADDR_CELLS,
    DEFAULT_SIZE_CELLS,
    is_enabled_node,
    reg_words,
    set_property,
)
from pyremu.utils.dev_tree.passes.walk_dts import DtRegion


class MemoryRewriter:
    """改写 /memory、/reserved-memory 与 /chosen."""

    def __init__(self, root: FdtNode) -> None:
        self._root = root

    @staticmethod
    def _is_memory_node(node: FdtNode) -> bool:
        name = node.get_name()
        return name == "memory" or name.startswith("memory@")

    def rewrite_memory(
        self,
        ram: DtRegion,
        addr_cells: int,
        size_cells: int,
    ) -> None:
        """把各有效 memory 节点的区间范围改写为 ram; 没有有效节点时新建."""
        words = reg_words(ram.base, ram.size, addr_cells, size_cells)
        found = False
        for sub in self._root.subdata:
            if not isinstance(sub, FdtNode) or not self._is_memory_node(sub):
                continue
            if not is_enabled_node(sub):
                continue
            set_property(sub, FdtPropertyWords("reg", words))
            found = True
        if found:
            return
        node = FdtNode("memory")
        node.append(FdtPropertyStrings("device_type", ["memory"]))
        node.append(FdtPropertyWords("reg", words))
        self._root.append(node)

    def add_reserved_memory(
        self,
        ranges: Sequence[IntPair],
        addr_cells: int,
        size_cells: int,
    ) -> None:
        """把 ranges 以 no-map 区间追加到 /reserved-memory."""
        node = child_node(self._root, "reserved-memory")
        if node is None:
            node = FdtNode("reserved-memory")
            node.append(FdtPropertyWords("#address-cells", [addr_cells]))
            node.append(FdtPropertyWords("#size-cells", [size_cells]))
            node.add_raw_attribute("ranges", b"")
            self._root.append(node)
        else:
            node_addr = cells_of_node(
                node, "#address-cells", DEFAULT_ADDR_CELLS
            )
            node_size = cells_of_node(node, "#size-cells", DEFAULT_SIZE_CELLS)
            if (node_addr, node_size) != (addr_cells, size_cells):
                raise ValueError(
                    f"/reserved-memory 的单元格数为 ({node_addr}, "
                    f"{node_size}), 与根节点的 ({addr_cells}, "
                    f"{size_cells}) 不一致"
                )
        offset = sum(1 for sub in node.subdata if isinstance(sub, FdtNode))
        for index, (base, size) in enumerate(ranges):
            child = FdtNode(f"reserved-{offset + index}@{base:x}")
            child.add_raw_attribute("no-map", b"")
            child.append(
                FdtPropertyWords(
                    "reg",
                    reg_words(base, size, addr_cells, size_cells),
                )
            )
            node.append(child)

    def rewrite_chosen(
        self,
        bootargs: str | None,
        initrd: IntPair | None,
    ) -> None:
        """把命令行、引导期熵种子与 initramfs 范围写入 /chosen."""
        node = child_node(self._root, "chosen")
        if node is None:
            node = FdtNode("chosen")
            self._root.append(node)
        if bootargs:
            set_property(node, FdtPropertyStrings("bootargs", [bootargs]))
        set_property(
            node, FdtPropertyBytes.init_raw("rng-seed", secure_bytes(64))
        )
        if initrd is None:
            return
        start, end = initrd
        set_property(
            node,
            FdtPropertyBytes.init_raw(
                "linux,initrd-start", struct.pack(">Q", start)
            ),
        )
        set_property(
            node,
            FdtPropertyBytes.init_raw(
                "linux,initrd-end", struct.pack(">Q", end)
            ),
        )
