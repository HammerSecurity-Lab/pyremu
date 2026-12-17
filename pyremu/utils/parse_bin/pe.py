#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""PE 解析: 提取各节与导出符号."""

lazy import lief

from pyremu.utils.parse_bin.common import FirmwareImage, FirmwareSegment


def parse_pe(
    path: str,
) -> FirmwareImage:
    """解析 PE 文件, 提取各节的机器码和入口地址。

    使用 LIEF 的 PE 解析器读取 section headers,
    提取所有包含原始数据的节 (.text / .rdata / .data 等)。
    PE 入口地址 = optional_header.addressof_entrypoint (RVA) + imagebase。
    """
    binary = lief.PE.parse(path)
    if binary is None:
        raise ValueError(f"LIEF failed to parse PE file: {path}")

    # PE 真实入口 = RVA + ImageBase
    image_base = binary.optional_header.imagebase
    entry_rva = binary.optional_header.addressof_entrypoint
    entry_point = image_base + entry_rva

    segments: list[FirmwareSegment] = []
    for sec in binary.sections:
        data = bytes(sec.content)
        if len(data) == 0:
            continue
        segments.append(
            FirmwareSegment(
                vaddr=image_base + sec.virtual_address,
                data=data,
                memsz=sec.virtual_size,
                name=(
                    sec.name.decode("utf-8", errors="replace")
                    if isinstance(sec.name, bytes)
                    else str(sec.name)
                ),
            )
        )

    # 提取导出符号, 即函数名与变量名到地址的映射
    symbols: dict[str, int] = {}

    exported = binary.get_export()
    if exported:
        for exp in exported.entries:
            tmp = str(exp.name)
            if len(tmp) > 0:
                symbols[tmp] = exp.value

    return FirmwareImage(
        entry_point=entry_point,
        segments=segments,
        format="pe",
        symbols=symbols,
    )
