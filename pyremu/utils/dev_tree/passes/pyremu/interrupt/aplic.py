# SPDX-LICENSE-IDENTIFIER: MIT
"""APLIC 节点."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pyremu.utils.dev_tree.passes.pyremu.types import BuildContext


def emit_aplic(
    ctx: BuildContext,
    phandle: int | None,
    imsic_phandle: int | None,
) -> None:
    """aplic@: 把有线中断转换为 MSI 消息, 经 msi-parent=<&imsic> 投递."""
    aplic_s = ctx.devices.aplic_s
    if aplic_s is None:
        return
    base = ctx.cfg.periph.aplic_s_base
    writer = ctx.writer
    writer.begin_node(f"aplic@{base:x}")
    writer.property_u32("phandle", phandle)
    writer.property_string("compatible", "riscv,aplic")
    writer.property_u32("#interrupt-cells", 2)
    writer.property("interrupt-controller", b"")
    writer.property_u32("riscv,num-sources", 128)
    writer.property_reg(base, aplic_s.size)
    writer.property_u32("msi-parent", imsic_phandle)
    writer.end_node()
