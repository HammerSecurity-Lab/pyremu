#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""配置与命令行文本文法定义及解析辅助."""

from pyremu.utils.type_aux.string.radix import parse_int

RESERVED_MEMORY_GRAMMAR = "item ::= BASE ':' SIZE (':' NAME (':' PURPOSE)?)?"


GrammarMatch = tuple[int, int, str, str]


def parse_reserved_memory_item(
    item: str,
) -> GrammarMatch:
    """按 RESERVED_MEMORY_GRAMMAR 解析一条保留内存声明."""
    parts = item.split(":", 3)
    if len(parts) < 2:
        raise ValueError(
            f"保留内存声明不符合 {RESERVED_MEMORY_GRAMMAR}: {item}"
        )
    base = parse_int(parts[0])
    size = parse_int(parts[1])
    if base < 0 or size <= 0:
        raise ValueError(f"保留内存声明的地址不能为负, 大小须大于 0: {item}")
    name = parts[2] if len(parts) >= 3 else ""
    purpose = parts[3] if len(parts) == 4 else ""
    return base, size, name, purpose
