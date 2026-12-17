# SPDX-LICENSE-IDENTIFIER: MIT
"""固定时钟节点."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pyremu.utils.dev_tree.passes.pyremu.types import BuildContext


def emit_clock(ctx: BuildContext, phandle: int) -> None:
    """fixed-clock: 使串口与 SPI 驱动在没有时钟控制器时也能 probe.

    devm_clk_get() 找不到 clocks 属性时返回 EPROBE_DEFER, 驱动永不匹配.
    """
    writer = ctx.writer
    writer.begin_node("clock")
    writer.property_u32("phandle", phandle)
    writer.property_string("compatible", "fixed-clock")
    writer.property_u32("#clock-cells", 0)
    writer.property_u32("clock-frequency", ctx.cfg.timebase_freq)
    writer.end_node()
