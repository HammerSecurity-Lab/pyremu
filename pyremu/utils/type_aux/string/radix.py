#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""进制、整数与十六进制转储相关的文本辅助."""

from pyremu.utils.mask import mask64


def fmt_hex(value: int, width: int = 0) -> str:
    """把整数写成十六进制文本; *width* 非零时补足前导零."""
    if width:
        return f"0x{value:0{width}x}"
    return f"0x{value:x}"


def fmt_addr(addr: int) -> str:
    """把地址写成 16 位十六进制, 带 0x 前缀."""
    return fmt_hex(addr, 16)


def hex_addr(v: int, styled: bool = True) -> str:
    """格式化为 16 位 hex: ``0x0000000080000000``.

    *styled* 为 True 时, 虚地址以蓝色高亮 (Rich tag).
    """
    raw = f"0x{mask64(v):016x}"
    if styled:
        return f"[bright_blue]{raw}[/]"
    return raw


def parse_int(value: str) -> int:
    """按 Python 的整数前缀规则解析整数."""
    return int(value, 0)


def format_int_literal(value: int, raw: str) -> str:
    """按原始文本风格输出整数: 带 0x 前缀时输出十六进制, 否则输出十进制."""
    return f"{value:#x}" if raw.lower().startswith("0x") else str(value)


def fmt_hexdump(data: bytes, addr: int = 0, columns: int = 16) -> str:
    """把字节序列转换为经典 hexdump 文本, 依次为地址列、十六进制列与 ASCII 列.

    Args:
        data: 原始字节.
        addr: 起始地址, 用于地址列显示.
        columns: 每行字节数, 默认为 16.
    """
    lines: list[str] = []
    for offset in range(0, len(data), columns):
        chunk = data[offset : offset + columns]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(
            f"  {fmt_addr(addr + offset)}  {hex_part:<{columns * 3 - 1}s}  "
            f"|{ascii_part}|"
        )
    return "\n".join(lines)


def dye_hexdump(data: bytes, addr: int = 0, columns: int = 16) -> str:
    """把字节序列转换为带 Rich 样式标记的 hexdump 文本.

    地址列用亮蓝色, ASCII 列用暗灰色.

    Args:
        data: 原始字节.
        addr: 起始地址, 用于地址列显示.
        columns: 每行字节数, 默认为 16.
    """
    lines: list[str] = []
    for offset in range(0, len(data), columns):
        chunk = data[offset : offset + columns]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        # ASCII 列写成 '[[' 后输出, 使 Rich 按字面显示该字符, 不把它解析为
        # 样式标记的开头.
        ascii_part = ascii_part.replace("[", "[[")
        lines.append(
            f"  [bright_blue]{fmt_addr(addr + offset)}[/]  "
            f"{hex_part:<{columns * 3 - 1}s}  [dim]|{ascii_part}|[/]"
        )
    return "\n".join(lines)
