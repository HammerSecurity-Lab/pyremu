# Copyright (c) 2019, Nordic Semiconductor
# SPDX-License-Identifier: BSD-3-Clause
#
# 本包由 Zephyr Project 的 python-devicetree 包中的 dtlib.py 拆分而来,
# 版权声明与许可条款见同目录下的 LICENSE.

"""DTS 解析包: 词法分析、语法分析与节点模型.

词法单元、词法分析、语法分析与节点模型分别位于 tokens, lexer, syntax 与
model 模块; source 模块负责文本规范化与解析入口.
"""

from pyremu.utils.dev_tree.dts.model import (
    DTError,
    Node,
    Property,
    to_num,
    to_nums,
    Type,
)
from pyremu.utils.dev_tree.dts.source import parse_dts_file, parse_dts_text
from pyremu.utils.dev_tree.dts.syntax import DT

__all__ = [
    "DT",
    "DTError",
    "Node",
    "Property",
    "Type",
    "parse_dts_file",
    "parse_dts_text",
    "to_num",
    "to_nums",
]
