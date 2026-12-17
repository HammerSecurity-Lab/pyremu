# SPDX-LICENSE-IDENTIFIER: MIT
"""PLIC 节点."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pyremu.utils.dev_tree.passes.pyremu.types import BuildContext


def emit_plic(
    ctx: BuildContext,
    phandle: int | None,
    cpu_phandles: list[int],
) -> None:
    """plic@: 每 hart 双 context (M+S): <&cpu_intc 11>, <&cpu_intc 9>.

    context 序号: 0=hart0 M, 1=hart0 S, 2=hart1 M, 3=hart1 S, ...
    OpenSBI 初始化 M-context, Linux 认领 S-context.
    """
    plic = ctx.devices.plic
    if plic is None:
        return
    plic_base = ctx.cfg.periph.plic_base
    writer = ctx.writer
    writer.begin_node(f"plic@{plic_base:x}")
    writer.property_u32("phandle", phandle)
    writer.property_string("compatible", "riscv,plic0")
    writer.property_u32("#interrupt-cells", 1)
    writer.property("interrupt-controller", b"")
    writer.property_reg(plic_base, plic.size)
    writer.property_u32("riscv,ndev", 128)
    plic_ie: list[int] = []
    for cpu_phandle in cpu_phandles:
        plic_ie.extend([cpu_phandle, 11, cpu_phandle, 9])
    writer.property(
        "interrupts-extended",
        struct.pack(">" + "I" * len(plic_ie), *plic_ie),
    )
    writer.end_node()
