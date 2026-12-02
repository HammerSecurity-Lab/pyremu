#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""Mach-O 解析: 提取各节、入口地址与符号表."""

import lief

from pyremu.utils.parse_bin.common import FirmwareImage, FirmwareSegment

# 内容不占文件中字节的节类型, 读取时按 memsz 零填充.
_ZEROFILL_TYPES = frozenset(
    t
    for t in (
        getattr(lief.MachO.Section.TYPE, "ZEROFILL", None),
        getattr(lief.MachO.Section.TYPE, "GB_ZEROFILL", None),
        getattr(lief.MachO.Section.TYPE, "THREAD_LOCAL_ZEROFILL", None),
    )
    if t is not None
)


def parse_mach_o(
    path: str,
) -> FirmwareImage:
    """解析 Mach-O 文件, 提取各节的机器码、入口地址与符号。

    胖格式含多种架构时取第一个架构. 入口地址取自 LC_MAIN 或
    LC_UNIXTHREAD 给出的 entryoff; 没有入口时取 0.
    """
    parsed = lief.MachO.parse(path)
    if parsed is None:
        raise ValueError(f"LIEF failed to parse Mach-O file: {path}")
    binary = parsed.at(0) if hasattr(parsed, "at") else parsed
    if binary is None:
        raise ValueError(f"LIEF returned no architecture for {path}")

    entry_point = binary.entrypoint if binary.has_entrypoint else 0

    segments: list[FirmwareSegment] = []
    for sec in binary.sections:
        if sec.type in _ZEROFILL_TYPES:
            data = b""
        else:
            data = bytes(sec.content)
        if sec.size == 0 and len(data) == 0:
            continue
        segments.append(
            FirmwareSegment(
                vaddr=sec.virtual_address,
                data=data,
                memsz=sec.size,
                name=str(sec.name),
            )
        )

    symbols: dict[str, int] = {}
    symbol_ranges: list[tuple[int, int, str]] = []
    for sym in binary.symbols:
        name = str(sym.name)
        if not name or sym.value == 0:
            continue
        symbols[name] = sym.value
        if sym.size > 0:
            symbol_ranges.append((sym.value, sym.value + sym.size, name))
    symbol_ranges.sort(key=lambda r: r[0])

    return FirmwareImage(
        entry_point=entry_point,
        segments=segments,
        format="mach-o",
        symbols=symbols,
        symbol_ranges=symbol_ranges,
    )
