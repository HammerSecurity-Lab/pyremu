# SPDX-LICENSE-IDENTIFIER: MIT
"""设备树改写的结果描述."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from pyremu.basic_types import IntPair
from pyremu.utils.dev_tree.passes.walk_dts import (
    DtDeviceNodes,
    DtRegion,
)


@dataclass(frozen=True)
class DeliveredTree:
    """模拟器写入交付设备树的内容.

    ram 为实际装配的主存, 改写 /memory; harts_num 为实际装配的 hart 数,
    改写 CPU 节点的 hart 编号; reserved_ranges 为平台保留区间,
    追加到 /reserved-memory; bootargs 与 initrd 写入 /chosen;
    devices 为芯片树没有声明、由模拟器补充的设备节点.
    """

    ram: DtRegion | None = None
    bootargs: str | None = None
    initrd: IntPair | None = None
    reserved_ranges: Sequence[IntPair] = ()
    devices: DtDeviceNodes = ()
    harts_num: int | None = None
