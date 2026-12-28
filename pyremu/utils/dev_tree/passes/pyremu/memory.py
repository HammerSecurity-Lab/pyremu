# SPDX-LICENSE-IDENTIFIER: MIT
"""设备树中的 /chosen、/memory 与 /reserved-memory 节点."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

from pyremu.basic_types import IntPair
from pyremu.crypto import secure_bytes
from pyremu.utils.dev_tree.passes.pyremu.types import Initrd

if TYPE_CHECKING:
    from pyremu.utils.dev_tree.passes.pyremu.peripheral.uart import (
        UartPort,
    )
    from pyremu.utils.dev_tree.passes.pyremu.types import BuildContext


class MemoryNodes:
    """生成内存与 /chosen 相关节点."""

    def __init__(self, ctx: BuildContext) -> None:
        self._writer = ctx.writer
        self._cfg = ctx.cfg

    def chosen(
        self,
        console_uart: UartPort | None,
        bootargs: str | None,
        initrd: Initrd | None,
    ) -> None:
        """生成 /chosen: stdout-path、命令行、熵种子与 initrd 范围."""
        if not (bootargs or initrd is not None or console_uart is not None):
            return
        writer = self._writer
        writer.begin_node("chosen")
        if console_uart is not None:
            writer.property_string(
                "stdout-path", f"/soc/serial@{console_uart.base:x}"
            )
        if bootargs:
            writer.property_string("bootargs", bootargs)

        # 引导期熵种子使内核在启动时完成 CRNG 初始化, 避免早期阻塞在
        # getrandom()/wait_for_random_bytes().
        writer.property("rng-seed", secure_bytes(64))
        if initrd is not None:
            writer.property(
                "linux,initrd-start", struct.pack(">Q", initrd.start)
            )
            writer.property("linux,initrd-end", struct.pack(">Q", initrd.end))
        writer.end_node()

    def memory(self) -> None:
        """/memory: 主 RAM 区间."""
        writer = self._writer
        writer.begin_node("memory")
        writer.property_string("device_type", "memory")
        writer.property_reg(self._cfg.ram_base, self._cfg.ram_size)
        writer.end_node()

    def reserved_memory(self, ranges: list[IntPair]) -> None:
        """/reserved-memory: 以 no-map 属性从 Linux 中移除物理区域."""
        if not ranges:
            return
        writer = self._writer
        writer.begin_node("reserved-memory")
        writer.property_u32("#address-cells", 2)
        writer.property_u32("#size-cells", 2)
        writer.property("ranges", b"")
        for idx, (base, size) in enumerate(ranges):
            writer.begin_node(f"reserved-{idx}@{base:x}")
            writer.property("no-map", b"")
            writer.property_reg(base, size)
            writer.end_node()
        writer.end_node()
