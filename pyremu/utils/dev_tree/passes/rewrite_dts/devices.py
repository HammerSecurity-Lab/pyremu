# SPDX-LICENSE-IDENTIFIER: MIT
"""交付设备树中的补充设备节点改写."""

from __future__ import annotations

from pyfdt.pyfdt import (
    FdtNode,
    FdtPropertyStrings,
    FdtPropertyWords,
)

from pyremu.utils.dev_tree.dtb.fdt_node import (
    cells_of_node,
    DEFAULT_ADDR_CELLS,
    DEFAULT_SIZE_CELLS,
    find_node,
    node_property,
    parent_of,
    phandle_of,
    reg_words,
    set_property,
)
from pyremu.utils.dev_tree.passes.walk_dts import (
    COMPAT_PLIC,
    DtDeviceNode,
)


class DeviceRewriter:
    """在中断控制器节点下追加模拟器补充的设备节点."""

    def __init__(self, root: FdtNode) -> None:
        self._root = root

    @staticmethod
    def _raise_plic_ndev(plic: FdtNode, irq: int) -> None:
        prop = node_property(plic, "riscv,ndev")
        current = (
            prop.words[0]
            if isinstance(prop, FdtPropertyWords) and prop.words
            else 0
        )
        if current < irq:
            set_property(plic, FdtPropertyWords("riscv,ndev", [irq]))

    def add_device(self, device: DtDeviceNode) -> None:
        """在中断控制器所在的节点下追加一个设备节点."""
        plic = find_node(self._root, COMPAT_PLIC)
        if plic is None:
            raise ValueError(
                f"芯片设备树中没有 PLIC 节点, 无法为 {device.name} 声明中断"
            )
        parent = parent_of(self._root, plic)
        if parent is None:
            parent = self._root
        addr_cells = cells_of_node(parent, "#address-cells", DEFAULT_ADDR_CELLS)
        size_cells = cells_of_node(parent, "#size-cells", DEFAULT_SIZE_CELLS)
        node = FdtNode(f"{device.name}@{device.region.base:x}")
        node.append(FdtPropertyStrings("compatible", [device.compatible]))
        reg = reg_words(
            device.region.base,
            device.region.size,
            addr_cells,
            size_cells,
        )
        node.append(FdtPropertyWords("reg", reg))
        node.append(FdtPropertyWords("interrupt-parent", [phandle_of(plic)]))
        node.append(FdtPropertyWords("interrupts", [device.irq]))
        parent.append(node)
        self._raise_plic_ndev(plic, device.irq)
