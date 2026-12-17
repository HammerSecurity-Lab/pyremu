# SPDX-LICENSE-IDENTIFIER: MIT
"""通用模型设备的设备树节点."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyremu.platform import DeviceExposure
from pyremu.utils.dev_tree.passes.pyremu.peripheral import common

if TYPE_CHECKING:
    from pyremu.utils.dev_tree.passes.pyremu.types import BuildContext


def _node_name(slot) -> str:
    raw = slot.option("node_name")
    name = str(raw) if raw else slot.name
    return f"{name.replace('_', '-')}@{slot.base:x}"


def emit_model_devices(
    ctx: BuildContext,
    interrupt_parent: int | None,
) -> None:
    """按槽位选项生成通用模型设备的节点."""
    for slot in ctx.devices.model_devices:
        if slot.exposure is not DeviceExposure.GUEST:
            continue
        compatible = slot.option("compatible")
        if not isinstance(compatible, str) or not compatible:
            continue
        writer = ctx.writer
        writer.begin_node(_node_name(slot))
        writer.property_string("compatible", compatible)
        writer.property_reg(slot.base, slot.size)
        if slot.irq > 0:
            common.emit_interrupts_extended(writer, interrupt_parent, slot.irq)
        writer.end_node()
