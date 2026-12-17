# SPDX-LICENSE-IDENTIFIER: MIT
"""关机与复位请求设备节点."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyremu.peripheral.consts import POWER_REG_CTRL
from pyremu.peripheral.power_ctrl import PowerRequest

if TYPE_CHECKING:
    from pyremu.utils.dev_tree.passes.pyremu.types import BuildContext


def _emit_syscon_child(
    ctx: BuildContext,
    name: str,
    compatible: str,
    phandle: int,
    value: int,
) -> None:
    writer = ctx.writer
    writer.begin_node(name)
    writer.property_string("compatible", compatible)
    writer.property_u32("regmap", phandle)
    writer.property_u32("offset", POWER_REG_CTRL)
    writer.property_u32("value", value)
    writer.end_node()


def emit_power_ctrl(ctx: BuildContext, phandle: int) -> None:
    """syscon@ + syscon-poweroff + syscon-reboot: 关机与复位请求设备.

    设备节点由 regmap 驱动按 compatible = "syscon" 接管; 两个子节点给出
    关机与复位要写入的偏移与取值, 由同名驱动经 regmap 写入.
    """
    power_ctrl = ctx.devices.power_ctrl
    if power_ctrl is None:
        return
    base = power_ctrl.base_addr
    writer = ctx.writer
    writer.begin_node(f"syscon@{base:x}")
    writer.property_string("compatible", "syscon")
    writer.property_reg(base, power_ctrl.size)
    writer.property_u32("phandle", phandle)
    writer.end_node()
    _emit_syscon_child(
        ctx,
        "poweroff",
        "syscon-poweroff",
        phandle,
        PowerRequest.SHUTDOWN,
    )
    _emit_syscon_child(
        ctx,
        "reboot",
        "syscon-reboot",
        phandle,
        PowerRequest.REBOOT,
    )
