# SPDX-LICENSE-IDENTIFIER: MIT
"""CLINT 节点."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pyremu.utils.dev_tree.passes.pyremu.types import BuildContext


def emit_clint(ctx: BuildContext, cpu_phandles: list[int]) -> None:
    """clint@: 每 hart 两条中断 <&cpu_intc 3 (MSI) &cpu_intc 7 (MTI)>."""
    clint_base = ctx.cfg.periph.clint_base
    writer = ctx.writer
    writer.begin_node(f"clint@{clint_base:x}")
    writer.property_string("compatible", "riscv,clint0")
    writer.property_reg(clint_base, 0x10000)
    ie_cells: list[int] = []
    for phandle in cpu_phandles:
        ie_cells.extend([phandle, 3, phandle, 7])
    writer.property(
        "interrupts-extended",
        struct.pack(">" + "I" * len(ie_cells), *ie_cells),
    )
    writer.end_node()
