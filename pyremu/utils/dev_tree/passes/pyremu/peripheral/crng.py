# SPDX-LICENSE-IDENTIFIER: MIT
"""随机数发生器节点."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pyremu.utils.dev_tree.passes.pyremu.types import BuildContext


def emit_crng(ctx: BuildContext) -> None:
    """crng@: 模拟随机数生成器, 基址取自 PeripheralConfig."""
    if ctx.devices.crng is None:
        return
    base = ctx.cfg.periph.crng_base
    writer = ctx.writer
    writer.begin_node(f"crng@{base:x}")
    writer.property_string("compatible", "crng")
    writer.property_reg(base, 0x1000)
    writer.end_node()
