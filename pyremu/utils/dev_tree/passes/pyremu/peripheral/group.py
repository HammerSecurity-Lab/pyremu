# SPDX-LICENSE-IDENTIFIER: MIT
"""外设节点生成协调器."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyremu.utils.dev_tree.passes.pyremu.peripheral import (
    clock,
    crng,
    gpio,
    i2c,
    model_device,
    power_ctrl,
    spi,
    uart,
    virtio,
    watchdog,
)

if TYPE_CHECKING:
    from pyremu.utils.dev_tree.dtb.writer import PhandleAllocator
    from pyremu.utils.dev_tree.passes.pyremu.types import BuildContext


class PeripheralNodes:
    """按顺序生成 /aliases 与 /soc 下的外设节点."""

    def __init__(self, ctx: BuildContext) -> None:
        self._ctx = ctx

    def emit_aliases(self) -> None:
        uart.emit_aliases(self._ctx)

    def emit_soc_nodes(
        self,
        phandles: PhandleAllocator,
        interrupt_parent: int | None,
    ) -> None:
        """在 /soc 中按顺序写入全部外设节点."""
        clock_phandle = phandles.take()
        power_phandle = phandles.take()
        if self._ctx.devices.uarts:
            clock.emit_clock(self._ctx, clock_phandle)
        uart.emit_uart_nodes(self._ctx, interrupt_parent, clock_phandle)
        spi.emit_spi(self._ctx, interrupt_parent, clock_phandle)
        i2c.emit_i2c(self._ctx)
        gpio.emit_gpio(self._ctx)
        virtio.emit_virtio_blk(self._ctx)
        virtio.emit_virtio_nets(self._ctx)
        watchdog.emit_watchdog(self._ctx, interrupt_parent)
        crng.emit_crng(self._ctx)
        model_device.emit_model_devices(self._ctx, interrupt_parent)
        power_ctrl.emit_power_ctrl(self._ctx, power_phandle)
