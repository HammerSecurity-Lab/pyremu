# SPDX-LICENSE-IDENTIFIER: MIT
"""芯片设备树解析包."""

from pyremu.utils.dev_tree.passes.walk_dts.model import ChipDt
from pyremu.utils.dev_tree.passes.walk_dts.parse import (
    parse_chip_dts,
    parse_chip_dts_text,
)
from pyremu.utils.dev_tree.passes.walk_dts.tree import COMPAT_PLIC
from pyremu.utils.dev_tree.passes.walk_dts.types import (
    ChipIrq,
    ChipPeriph,
    DtDeviceNode,
    DtDeviceNodes,
    DtDeviceRequest,
    DtRegion,
    DtUnsupportedDevice,
    region_text,
)

__all__ = [
    "COMPAT_PLIC",
    "ChipDt",
    "ChipIrq",
    "ChipPeriph",
    "DtDeviceNode",
    "DtDeviceNodes",
    "DtDeviceRequest",
    "DtRegion",
    "DtUnsupportedDevice",
    "parse_chip_dts",
    "parse_chip_dts_text",
    "region_text",
]
