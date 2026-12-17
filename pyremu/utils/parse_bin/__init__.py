#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""跨平台二进制解析器: 从 ELF / PE / Mach-O / 二进制固件中提取机器码。

支持格式:
- ELF    (Linux 可执行文件, RISC-V firmware)
- PE     (Windows 可执行文件)
- Mach-O (macOS 可执行文件)
- Raw binary (llvm-objcopy -O binary 等工具生成的纯机器码)

格式识别通过文件头魔数自动完成, 各格式的解析分别位于 elf, pe, mach_o 与 bin.
"""

from os import PathLike

from pyremu.utils.parse_bin.bin import parse_raw
from pyremu.utils.parse_bin.common import (
    detect_format,
    ELF_MAGIC,
    FirmwareImage,
    FirmwareSegment,
    MACHO_MAGICS,
    PE_MAGIC,
)
from pyremu.utils.parse_bin.elf import (
    ELF64_SYM_FMT,
    ELF64_SYM_SIZE,
    parse_elf,
    parse_elf_entry,
    STB_LOCAL,
    STT_FUNC,
)
from pyremu.utils.parse_bin.mach_o import parse_mach_o
from pyremu.utils.parse_bin.pe import parse_pe
from pyremu.utils.wrapper import seize_err_if_any

__all__ = [
    "ELF64_SYM_FMT",
    "ELF64_SYM_SIZE",
    "ELF_MAGIC",
    "FirmwareImage",
    "FirmwareSegment",
    "MACHO_MAGICS",
    "PE_MAGIC",
    "STB_LOCAL",
    "STT_FUNC",
    "detect_format",
    "parse_firmware",
    "parse_elf",
    "parse_elf_entry",
    "parse_mach_o",
    "parse_pe",
    "parse_raw",
]


@seize_err_if_any()
def parse_firmware(
    path: str | PathLike,
    base_addr: int = 0,
) -> FirmwareImage | None:
    """跨平台固件解析入口: 自动识别格式并提取机器码。

    格式识别:
        ELF, 即 \\x7fELF 魔数, 提取 LOAD 段与 entrypoint
        PE, 即 MZ 魔数, 提取节内容与 entrypoint,
        入口地址由 RVA 加 ImageBase 得到
        Mach-O, 即 0xfeedface 等魔数, 提取各节与 entrypoint
        其他格式按原始二进制处理, 全部字节映射到 base_addr

    Args:
        path: 固件文件路径。
        base_addr: 原始二进制格式的加载基址, 其余格式下忽略。

    Returns:
        FirmwareImage 包含入口地址、内存段列表和格式标记; 解析失败返回 None。
    """
    fmt = detect_format(path)
    if fmt == "elf":
        return parse_elf(path)
    if fmt == "pe":
        return parse_pe(path)
    if fmt == "mach-o":
        return parse_mach_o(path)
    return parse_raw(path, base_addr)
