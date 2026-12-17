#!/usr/bin/env python3
# -*- coding: utf-8
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""设备树的读取、改写与生成.

各模块的分工: dts 负责 DTS 的词法与文法分析; dtb 负责设备树写口与序列化;
passes 包含 walker、rewrite 与 builder 三个处理阶段, 分别完成平台参数
识别、芯片树改写与按平台配置生成 DTB.
"""

from pyremu.utils.dev_tree.dtb import fdt_node
from pyremu.utils.dev_tree.dtb.fdt_node import (
    cells_for,
    cells_of_node,
    child_node,
    decode_cells,
    DEFAULT_ADDR_CELLS,
    DEFAULT_SIZE_CELLS,
    encode_cells,
    find_node,
    has_compatible,
    is_enabled_node,
    iter_nodes,
    node_property,
    parent_of,
    phandle_of,
    reg_words,
    set_property,
)
from pyremu.utils.dev_tree.dts import (
    DT,
    DTError,
    Node,
    Property,
    to_num,
    to_nums,
    Type,
)
from pyremu.utils.dev_tree.passes.pyremu import (
    build_default_dtb,
    DefaultDtbDev,
    Initrd,
    UartPort,
)
from pyremu.utils.dev_tree.passes.rewrite_dts import (
    chip_dt_to_dtb,
    DeliveredTree,
)
from pyremu.utils.dev_tree.passes.walk_dts import (
    ChipDt,
    ChipIrq,
    ChipPeriph,
    DtDeviceNode,
    DtDeviceRequest,
    DtRegion,
    parse_chip_dts,
    parse_chip_dts_text,
    region_text,
)

__all__ = [
    "DEFAULT_ADDR_CELLS",
    "DEFAULT_SIZE_CELLS",
    "ChipDt",
    "ChipIrq",
    "ChipPeriph",
    "DT",
    "DTError",
    "DefaultDtbDev",
    "UartPort",
    "DeliveredTree",
    "DtDeviceNode",
    "DtDeviceRequest",
    "DtRegion",
    "Initrd",
    "Node",
    "Property",
    "Type",
    "build_default_dtb",
    "cells_for",
    "cells_of_node",
    "child_node",
    "chip_dt_to_dtb",
    "decode_cells",
    "encode_cells",
    "fdt_node",
    "find_node",
    "has_compatible",
    "is_enabled_node",
    "iter_nodes",
    "node_property",
    "parent_of",
    "parse_chip_dts",
    "parse_chip_dts_text",
    "phandle_of",
    "reg_words",
    "region_text",
    "set_property",
    "to_num",
    "to_nums",
]
