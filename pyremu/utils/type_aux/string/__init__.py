#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""字符串格式化与解析辅助: 网络、进制转换、通用尺寸与文本展示."""

from pyremu.utils.type_aux.string.grammar import (
    parse_reserved_memory_item,
    RESERVED_MEMORY_GRAMMAR,
)
from pyremu.utils.type_aux.string.network import (
    fmt_ipv4,
    fmt_ipv6,
    fmt_mac,
    uuid_text,
)
from pyremu.utils.type_aux.string.radix import (
    dye_hexdump,
    fmt_addr,
    fmt_hex,
    fmt_hexdump,
    format_int_literal,
    hex_addr,
    parse_int,
)
from pyremu.utils.type_aux.string.size import (
    fmt_instr_count,
    fmt_size,
    parse_size,
    SIZE_UNITS,
)
from pyremu.utils.type_aux.string.text import (
    bytes_to_utf8,
    flag_names,
    fmt_display_name,
    group_order,
    join_names,
)

__all__ = [
    "RESERVED_MEMORY_GRAMMAR",
    "SIZE_UNITS",
    "bytes_to_utf8",
    "dye_hexdump",
    "flag_names",
    "fmt_addr",
    "fmt_display_name",
    "fmt_hex",
    "fmt_hexdump",
    "fmt_instr_count",
    "fmt_ipv4",
    "fmt_ipv6",
    "fmt_mac",
    "fmt_size",
    "format_int_literal",
    "group_order",
    "hex_addr",
    "join_names",
    "parse_int",
    "parse_reserved_memory_item",
    "parse_size",
    "uuid_text",
]
