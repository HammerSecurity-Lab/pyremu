# SPDX-LICENSE-IDENTIFIER: MIT
"""I2C 主控节点."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pyremu.utils.dev_tree.passes.pyremu.types import BuildContext


def emit_i2c(ctx: BuildContext) -> None:
    """i2c@: I2C 主控."""
    if ctx.devices.i2c_gen is None:
        return
    base = ctx.cfg.periph.i2c_base
    writer = ctx.writer
    writer.begin_node(f"i2c@{base:x}")
    writer.property_string("compatible", "i2c0")
    writer.property_reg(base, 0x1000)
    writer.end_node()
