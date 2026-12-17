# SPDX-LICENSE-IDENTIFIER: MIT
"""virtio-mmio 块设备与网卡节点."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyremu.platform import DeviceExposure
from pyremu.utils.dev_tree.passes.pyremu.peripheral import common

if TYPE_CHECKING:
    from pyremu.utils.dev_tree.passes.pyremu.types import BuildContext


def _emit_node(ctx: BuildContext, base: int, irq: int) -> None:
    writer = ctx.writer
    writer.begin_node(f"virtio@{base:x}")
    writer.property_string("compatible", "virtio,mmio")
    writer.property_reg(base, 0x200)
    common.emit_interrupts(writer, irq)
    writer.end_node()


def emit_virtio_blk(ctx: BuildContext) -> None:
    """virtio@: 虚拟块设备."""
    if ctx.devices.virtio_blk is None:
        return
    _emit_node(
        ctx,
        ctx.cfg.periph.virtio_blk_base,
        ctx.cfg.periph.virtio_blk_irq,
    )


def emit_virtio_nets(ctx: BuildContext) -> None:
    """virtio@: 进入设备树的 virtio 网卡实例.

    中断进入 M 域的实例不生成节点: 树中出现该中断源会被 S 模式内核在自己的
    S context 上使能, 一置位即产生 SEIP, 而 SEIP 由宿主 S 模式支配.
    """
    for slot, _net in ctx.devices.virtio_nets:
        if slot.exposure is not DeviceExposure.GUEST:
            continue
        _emit_node(ctx, slot.base, slot.irq)
