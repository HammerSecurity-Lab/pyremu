# SPDX-LICENSE-IDENTIFIER: MIT
"""外设节点共用的中断属性编码."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

from pyremu.configs_gen import PYREMU_AIA

if TYPE_CHECKING:
    from pyremu.utils.dev_tree.dtb.writer import DtbWriter

# APLIC 有线中断触发类型:
# UART0 / virtio 均为 IRQ_TYPE_LEVEL_HIGH (0x4), 非 0 (NONE).
# 写 0 会让内核 aplic_irq_set_type 配成 SM_INACTIVE, 完成中断永不投递.
IRQ_TYPE_LEVEL_HIGH = 0x4


def _irq_parent(interrupt_parent: int | None) -> int:
    return interrupt_parent if interrupt_parent is not None else 1


def emit_interrupts_extended(
    writer: DtbWriter,
    interrupt_parent: int | None,
    irq: int,
) -> None:
    """写入 interrupts-extended, 单元数随编译期 AIA 开关变化."""
    parent = _irq_parent(interrupt_parent)
    if PYREMU_AIA:
        value = struct.pack(">III", parent, irq, IRQ_TYPE_LEVEL_HIGH)
    else:
        value = struct.pack(">II", parent, irq)
    writer.property("interrupts-extended", value)


def emit_interrupts(writer: DtbWriter, irq: int) -> None:
    """写入继承 interrupt-parent 的 interrupts 属性."""
    if PYREMU_AIA:
        writer.property(
            "interrupts",
            struct.pack(">II", irq, IRQ_TYPE_LEVEL_HIGH),
        )
    else:
        writer.property_u32("interrupts", irq)
