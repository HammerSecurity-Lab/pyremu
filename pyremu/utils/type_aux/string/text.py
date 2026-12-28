#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""通用文本展示与名称排序辅助."""

import unicodedata

from pyremu.basic_types import FlagTable, IntStrPair


def join_names(names: list[str], empty: str = "-") -> str:
    """把名称列表以逗号分隔连接; 列表为空时返回 *empty*."""
    return ", ".join(names) if names else empty


def flag_names(value: int, table: FlagTable) -> list[str]:
    """按位取出 *table* 中登记的名称; 未登记的高位以十六进制附在末尾."""
    names = [name for bit, name in table if value & bit]
    known = 0
    for bit, _name in table:
        known |= bit
    unknown = value & ~known
    if unknown:
        names.append(f"unknown=0x{unknown:x}")
    return names


def bytes_to_utf8(raw: bytes) -> str:
    """按第一个 0 字节截断, 再以 UTF-8 解码, 无法解码的字节替换为 U+FFFD."""
    return raw.split(b"\x00", 1)[0].decode("utf-8", "replace")


def _escape_nonprintable(ch: str) -> str:
    """把控制字符、格式字符与代理字符写成反斜杠转义形式."""
    code = ord(ch)
    if code <= 0xFF:
        return f"\\x{code:02x}"
    if code <= 0xFFFF:
        return f"\\u{code:04x}"
    return f"\\U{code:08x}"


def fmt_display_name(text: str) -> str:
    """把文件名或路径写成可直接复制的形式.

    不可打印的字符写成转义形式; 结果含空白或已发生转义时用引号包围,
    使含空白的文件名在 ``sym load`` 中仍可作为单个参数给出.
    """
    escaped = "".join(
        _escape_nonprintable(ch)
        if unicodedata.category(ch).startswith("C")
        else ch
        for ch in text
    )
    if escaped == text and not any(ch.isspace() for ch in text):
        return text
    if '"' not in escaped:
        return f'"{escaped}"'
    if "'" not in escaped:
        return f"'{escaped}'"
    return '"' + escaped.replace("\\", "\\\\").replace('"', '\\"') + '"'


def group_order(key: str) -> IntStrPair:
    """字典序排序: 字母先 (a-z), 再数字, 再下划线, 再点, 最后其他."""
    c = key.lower()
    if "a" <= c <= "z":
        return (0, c)
    if "0" <= c <= "9":
        return (1, c)
    if c == "_":
        return (2, c)
    if c == ".":
        return (3, c)
    return (4, c)
