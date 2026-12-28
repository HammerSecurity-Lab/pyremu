#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""命令行启动的装配上下文与固定常量."""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field

from pyremu.basic_types import IntPair
from pyremu.platform import PeripheralConfig, PlatformParams
from pyremu.utils import dev_tree
from pyremu.utils.parse_bin import FirmwareImage

PreloadInfo = list[IntPair]


@dataclass(slots=True)
class BootContext:
    """一次命令行启动的装配状态, 由各步骤依次填写.

    跨越多个步骤的取值集中在此, 各步骤只接收本上下文与自身需要的对象.
    """

    ns: argparse.Namespace
    chip: dev_tree.ChipDt | None = None
    platform: PlatformParams | None = None
    image: FirmwareImage | None = None
    load_offset: int = 0
    prog_cnt: int = 0
    periph: PeripheralConfig | None = None
    bootargs: str | None = None
    disk_image: str | None = None
    fdt_addr: int | None = None
    preload_info: PreloadInfo = field(default_factory=list)
    target_entry: int | None = None
