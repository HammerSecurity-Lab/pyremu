# SPDX-LICENSE-IDENTIFIER: MIT
"""GPIO 控制器节点."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pyremu.utils.dev_tree.passes.pyremu.types import BuildContext


def emit_gpio(ctx: BuildContext) -> None:
    """gpio@: 通用输入输出控制器."""
    if ctx.devices.gpio is None:
        return
    base = ctx.cfg.periph.gpio_base
    writer = ctx.writer
    writer.begin_node(f"gpio@{base:x}")
    writer.property_string("compatible", "gpio0")
    writer.property_reg(base, 0x1000)
    writer.end_node()
