# SPDX-LICENSE-IDENTIFIER: MIT
"""SPI 主控与从设备节点."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

from pyremu.platform import SpiDevice
from pyremu.utils.dev_tree.passes.pyremu.peripheral import common

if TYPE_CHECKING:
    from pyremu.utils.dev_tree.passes.pyremu.types import BuildContext


def _emit_child(
    ctx: BuildContext,
    device: SpiDevice,
    interrupt_parent: int | None,
) -> None:
    writer = ctx.writer
    writer.begin_node(f"{device.name}@{device.cs:x}")
    writer.property_string("compatible", device.compatible)
    writer.property_u32("reg", device.cs)
    speed = device.option("spi-max-frequency", 7_500_000)
    writer.property_u32("spi-max-frequency", int(speed))
    if device.irq:
        common.emit_interrupts_extended(writer, interrupt_parent, device.irq)
    writer.end_node()


def emit_spi(
    ctx: BuildContext,
    interrupt_parent: int | None,
    clock_phandle: int,
) -> None:
    """spi@: SPI 主控与挂接的从设备."""
    if ctx.devices.spi is None:
        return
    p = ctx.cfg.periph
    base = p.spi_base
    writer = ctx.writer
    writer.begin_node(f"spi@{base:x}")
    if p.spi_model == "fifo":
        writer.property_string("compatible", "sifive,spi0")
        writer.property("clocks", struct.pack(">I", clock_phandle))
        common.emit_interrupts_extended(writer, interrupt_parent, p.spi_irq)
    else:
        writer.property_string("compatible", "spi0")
    writer.property_reg(base, 0x1000)
    writer.property_u32("#address-cells", 1)
    writer.property_u32("#size-cells", 0)
    for device in p.spi_devices:
        _emit_child(ctx, device, interrupt_parent)
    writer.end_node()
