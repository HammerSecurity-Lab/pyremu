# SPDX-LICENSE-IDENTIFIER: MIT
"""串口设备树节点与 /aliases."""

from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import TYPE_CHECKING

from pyremu.utils.dev_tree.passes.pyremu.peripheral import common

if TYPE_CHECKING:
    from pyremu.utils.dev_tree.passes.pyremu.types import BuildContext


@dataclass(frozen=True, slots=True)
class UartPort:
    """一个串口在设备树中的节点参数.

    字段:
        base: MMIO 窗口起始地址.
        irq: 中断源编号.
        is_console: 该串口是否作为控制台.
        is_exposed: 该串口是否进入设备树.
    """

    base: int
    irq: int
    is_console: bool = False
    is_exposed: bool = True


def emit_aliases(ctx: BuildContext) -> None:
    """/aliases: 串口别名 (SiFive UART 驱动 probe 需要 serialN)."""
    exposed = [uart for uart in ctx.devices.uarts if uart.is_exposed]
    if not exposed:
        return
    ctx.writer.begin_node("aliases")
    for index, uart in enumerate(exposed):
        ctx.writer.property_string(
            f"serial{index}", f"/soc/serial@{uart.base:x}"
        )
    ctx.writer.end_node()


def _emit_node(
    ctx: BuildContext,
    uart: UartPort,
    interrupt_parent: int | None,
    clock_phandle: int,
) -> None:
    writer = ctx.writer
    writer.begin_node(f"serial@{uart.base:x}")
    writer.property_string("compatible", "sifive,uart0")
    writer.property_string("status", "okay")
    writer.property_reg(uart.base, 0x1000)
    writer.property("clocks", struct.pack(">I", clock_phandle))
    common.emit_interrupts_extended(writer, interrupt_parent, uart.irq)
    writer.end_node()


def emit_uart_nodes(
    ctx: BuildContext,
    interrupt_parent: int | None,
    clock_phandle: int,
) -> None:
    """serial@: 全部进入设备树的串口."""
    for uart in ctx.devices.uarts:
        if not uart.is_exposed:
            continue
        _emit_node(ctx, uart, interrupt_parent, clock_phandle)
