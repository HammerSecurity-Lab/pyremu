# SPDX-LICENSE-IDENTIFIER: MIT
"""看门狗节点."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

from pyremu.configs_gen import TIMER_FREQ
from pyremu.utils.dev_tree.passes.pyremu.peripheral.common import (
    IRQ_TYPE_LEVEL_HIGH,
)

if TYPE_CHECKING:
    from pyremu.utils.dev_tree.passes.pyremu.types import BuildContext


def emit_watchdog(ctx: BuildContext, interrupt_parent: int | None) -> None:
    """watchdog@: 每个 hart 一段倒计数器的看门狗.

    `clock-frequency` 取 TIMER_FREQ, 与 WDOG_TIMEOUT 的计数单位相同. 不写
    `clocks`: 串口节点已生成 fixed-clock 节点, 再生成一个会与同级节点重名.
    """
    watchdog = ctx.devices.watchdog
    if watchdog is None:
        return
    irq = ctx.cfg.periph.watchdog_irq
    base = watchdog.base_addr
    parent = interrupt_parent if interrupt_parent is not None else 1
    writer = ctx.writer
    writer.begin_node(f"watchdog@{base:x}")
    writer.property_string("compatible", "pyremu,hart-watchdog-1.0")
    writer.property_string("status", "okay")
    writer.property_reg(base, watchdog.size)
    writer.property_u32("clock-frequency", TIMER_FREQ)
    writer.property_u32("pyremu,num-harts", watchdog.harts_num)
    # APLIC 取 <中断源编号 flags> 两格, PLIC 取 <中断源编号> 一格.
    if ctx.is_aia:
        writer.property(
            "interrupts-extended",
            struct.pack(">III", parent, irq, IRQ_TYPE_LEVEL_HIGH),
        )
    else:
        writer.property(
            "interrupts-extended",
            struct.pack(">II", parent, irq),
        )
    writer.end_node()
