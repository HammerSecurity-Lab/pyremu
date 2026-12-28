# SPDX-LICENSE-IDENTIFIER: MIT
"""交付设备树中的 CPU 编号与中断控制器列表改写."""

from __future__ import annotations

from collections.abc import Sequence

from pyfdt.pyfdt import (
    FdtNode,
    FdtPropertyStrings,
    FdtPropertyWords,
)

from pyremu.basic_types import IntPair
from pyremu.utils.dev_tree.dtb.fdt_node import (
    cells_of_node,
    child_node,
    decode_cells,
    DEFAULT_ADDR_CELLS,
    encode_cells,
    is_enabled_node,
    iter_nodes,
    node_property,
    phandle_of,
    set_property,
)
from pyremu.utils.wrapper import raise_as

CpuNodePair = tuple[FdtNode, FdtNode | None]


class CpuRewriter:
    """改写 CPU 节点的 hart 编号与中断控制器列表."""

    def __init__(self, root: FdtNode) -> None:
        self._root = root

    @staticmethod
    def _is_cpu_node(node: FdtNode) -> bool:
        prop = node_property(node, "device_type")
        return isinstance(prop, FdtPropertyStrings) and prop.strings[:1] == [
            "cpu"
        ]

    @staticmethod
    def _declared_hart_id(node: FdtNode) -> int | None:
        prop = node_property(node, "reg")
        if not isinstance(prop, FdtPropertyWords) or not prop.words:
            return None
        return decode_cells(prop.words)

    @staticmethod
    def _cpu_intc_node(cpu: FdtNode) -> FdtNode | None:
        for sub in cpu.subdata:
            if (
                isinstance(sub, FdtNode)
                and node_property(sub, "interrupt-controller") is not None
            ):
                return sub
        return None

    def _cpu_nodes(self) -> list[CpuNodePair]:
        cpus = child_node(self._root, "cpus")
        return (
            []
            if cpus is None
            else [
                (sub, self._cpu_intc_node(sub))
                for sub in cpus.subdata
                if isinstance(sub, FdtNode) and self._is_cpu_node(sub)
            ]
        )

    @staticmethod
    def _hart_hwirq_pattern(
        pairs: Sequence[IntPair],
    ) -> list[int] | None:
        groups: dict[int, list[int]] = {}
        for phandle, hwirq in pairs:
            groups.setdefault(phandle, []).append(hwirq)
        sequences = list(groups.values())
        if any(sequence != sequences[0] for sequence in sequences[1:]):
            return None
        return sequences[0]

    def rewrite_cpus(self, harts_num: int) -> list[str]:
        """把处理器节点的 hart 编号改写为装配的编号, 返回改写说明."""
        cpus = child_node(self._root, "cpus")
        if cpus is None:
            return []
        addr_cells = cells_of_node(cpus, "#address-cells", DEFAULT_ADDR_CELLS)
        messages: list[str] = []
        index = 0
        for sub in cpus.subdata:
            if not isinstance(sub, FdtNode) or not self._is_cpu_node(sub):
                continue
            name = sub.get_name()
            if index >= harts_num:
                set_property(sub, FdtPropertyStrings("status", ["disabled"]))
                messages.append(
                    f"CPU 节点 {name} 超出装配的 hart 数 {harts_num},"
                    " 已标记为 disabled"
                )
                index += 1
                continue
            with raise_as(
                ValueError,
                ValueError(
                    f"{name} 的 hart 编号无法写入 {addr_cells} 个地址单元格"
                ),
            ):
                reg = encode_cells(index, addr_cells)
            declared = self._declared_hart_id(sub)
            if declared != index:
                text = "未声明" if declared is None else f"0x{declared:x}"
                messages.append(
                    f"CPU 节点 {name} 的 reg 为 {text},"
                    f" 与装配的 hart 编号 {index} 不一致, 已改写"
                )
            set_property(sub, FdtPropertyWords("reg", reg))
            index += 1
        return messages

    def rewrite_intc_hart_lists(self, harts_num: int) -> list[str]:
        """把列出处理器中断控制器的 interrupts-extended 补全到全部 hart."""
        if harts_num < 1:
            return []
        nodes = self._cpu_nodes()
        if len(nodes) < harts_num:
            raise ValueError(
                f"处理器节点只有 {len(nodes)} 个, 少于装配的 hart 数 "
                f"{harts_num}"
            )
        for index, (cpu, intc) in enumerate(nodes[:harts_num]):
            if not is_enabled_node(cpu):
                raise ValueError(
                    f"处理器节点 {cpu.get_name()} 未启用,"
                    f" 无法为 hart {index} 列出中断控制器"
                )
            if intc is None:
                raise ValueError(
                    f"处理器节点 {cpu.get_name()} 没有中断控制器子节点"
                )
        phandles = [phandle_of(intc) for _, intc in nodes[:harts_num]]
        known = {phandle_of(intc) for _, intc in nodes if intc is not None}
        messages: list[str] = []
        for node in iter_nodes(self._root):
            prop = node_property(node, "interrupts-extended")
            if not isinstance(prop, FdtPropertyWords) or len(prop.words) % 2:
                continue
            pairs = list(zip(prop.words[0::2], prop.words[1::2], strict=True))
            if not pairs or any(phandle not in known for phandle, _ in pairs):
                continue
            pattern = self._hart_hwirq_pattern(pairs)
            if pattern is None:
                continue
            words = [
                word
                for phandle in phandles
                for hwirq in pattern
                for word in (phandle, hwirq)
            ]
            if words == prop.words:
                continue
            set_property(node, FdtPropertyWords("interrupts-extended", words))
            name = node.get_name()
            listed = len({phandle for phandle, _ in pairs})
            if listed < harts_num:
                messages.append(
                    f"节点 {name} 的 interrupts-extended 只列出 {listed} "
                    f"个 hart, 已按装配的 {harts_num} 个 hart 列出中断控制器"
                )
            else:
                messages.append(
                    f"节点 {name} 的 interrupts-extended 的 hart 顺序"
                    "与装配顺序不一致, 已按装配顺序改写"
                )
        return messages
