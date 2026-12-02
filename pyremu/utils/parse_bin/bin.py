#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""原始二进制解析: 全部字节作为一段映射到给定的加载基址."""

from os import PathLike
from pathlib import Path

from pyremu.utils.parse_bin.common import FirmwareImage, FirmwareSegment


def parse_raw(
    path: str | PathLike,
    base_addr: int = 0,
) -> FirmwareImage:
    """加载纯二进制固件文件, 全部字节作为一个段映射到 base_addr。

    llvm-objcopy -O binary 等工具生成的 .bin 文件无元数据,
    调用者必须提供正确的加载基址。
    """
    data = Path(path).read_bytes()
    return FirmwareImage(
        entry_point=base_addr,
        segments=[
            FirmwareSegment(
                vaddr=base_addr,
                data=data,
                memsz=len(data),
            )
        ],
        format="raw",
        symbols={},
    )
