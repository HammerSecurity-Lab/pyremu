#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""跨格式共用的镜像类型、魔数与格式检测."""

from dataclasses import dataclass, field
from os import PathLike

SymbolRange = tuple[int, int, str]
SymbolRanges = list[SymbolRange]

ELF_MAGIC = b"\x7fELF"
PE_MAGIC = b"MZ"

# Mach-O 的薄格式与胖格式文件头, 覆盖大小端与 32/64 位.
MACHO_MAGICS = frozenset(
    {
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"\xbe\xba\xfe\xca",
        b"\xca\xfe\xba\xbf",
        b"\xbf\xba\xfe\xca",
    }
)


@dataclass
class FirmwareSegment:
    """从固件中提取的一段连续内存区域。

    Attributes:
        vaddr: 虚拟地址 (裸金属场景下即为物理地址)。
        data: 需要加载到该地址的原始字节。
        memsz: 内存中的大小 (可能大于 len(data), 超出部分零填充)。
        name: 段名 (ELF 为所含节名逗号拼接, PE 为节名, raw 为空).
    """

    vaddr: int
    data: bytes
    memsz: int
    name: str = ""


@dataclass
class FirmwareImage:
    """已解析的固件镜像, 可直接加载到模拟器中。

    Attributes:
        entry_point: 程序入口虚拟地址。
        segments: 需要加载到内存的各段, 至少包含 .text 代码段。
        format: 原始文件格式 ("elf", "pe", "mach-o", "raw")。
        symbols: 符号名到地址的映射。ELF 从 .symtab 提取已定义的非零符号;
            PE 从导出表提取; Mach-O 从符号表提取; 原始二进制为空字典。
        symbol_ranges: 符号地址范围列表, 按起始地址升序排列.
            (start, end, name): 供二分查找做 PC 到名称的解析.
    """

    entry_point: int
    segments: list[FirmwareSegment]
    format: str
    symbols: dict[str, int] = field(default_factory=dict)
    symbol_ranges: SymbolRanges = field(default_factory=list)


def detect_format(
    path: PathLike | str,
) -> str:
    """通过文件头魔数检测固件格式。

    Returns:
        "elf", "pe", "mach-o", 或 "raw".
    """
    with open(path, "rb") as f:
        header = f.read(4)

    if header[:4] == ELF_MAGIC:
        return "elf"
    if header[:2] == PE_MAGIC:
        return "pe"
    if header[:4] in MACHO_MAGICS:
        return "mach-o"
    return "raw"
