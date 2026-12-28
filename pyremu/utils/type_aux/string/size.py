#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""通用尺寸与计数文本格式化及解析辅助."""

from pyremu.basic_types import StrIntPair

_TRI_SPLIT = [
    "",
    "K",
    "M",
    "B",
    "Qa",
    "Qi",
    "Sx",
    "Sp",
    "Oc",
    "No",
    "DcUd",
    "Dd",
    "Td",
    "Qad",
    "Qid",
    "Sxd",
    "Spd",
    "Ocd",
    "Nod",
    "VgUvg",
    "Dvg",
    "Tvg",
    "Qavg",
    "Qivg",
    "Sxvg",
    # Sxvg Spvg Ocvg Novg TgUtg
    # Dtg Ttg Qatg Qitg Sxtg
    # Sptg Octg Notg QagUqag
    # Dqag Tqag Qaqag QiQag
    # Sxqag Spqag Ocqag Noqag Qig
]

SIZE_UNITS: tuple[StrIntPair, ...] = (
    # ("YB", pow(2, 80)), noqa: ERA001
    # ("ZB", pow(2, 70)), noqa: ERA001
    ("EB", 1 << 60),
    ("PB", 1 << 50),
    ("TB", 1 << 40),
    ("GB", 1 << 30),
    ("MB", 1 << 20),
    ("KB", 1 << 10),
    ("B", 1),
)


def fmt_size(n: int) -> str:
    """human-readable 尺寸, 超出最大单位时落到最远单位."""
    for name, threshold in SIZE_UNITS:
        if n >= threshold:
            return f"{n / threshold:.3f} {name}"
    return f"{n} B"


def _unit_multiplier(unit: str) -> int | None:
    """单位后缀对应的字节倍数; 无单位或 B 为 1, 无法识别时返回 None.

    单位写法不区分大小写.
    """
    unit = unit.upper()
    if not unit or unit == "B":
        return 1
    # IEC 写法 (KiB/MiB/...) 与十进制写法 (KB/MB/...) 归一到一个字母.
    if unit.endswith("IB"):
        unit = unit[:-2]
    elif unit.endswith("B"):
        unit = unit[:-1]
    for name, mul in SIZE_UNITS:
        if len(name) > 1 and unit == name[0]:
            return mul
    return None


def _parse_decimal_size(s: str, text: str) -> int:
    """解析十进制部分; *text* 只用于错误消息."""
    idx = 0
    while idx < len(s) and s[idx].isdigit():
        idx += 1
    number = s[:idx]
    if not number:
        raise ValueError(f"大小必须以数字开头: {text!r}")
    mul = _unit_multiplier(s[idx:].strip())
    if mul is None:
        raise ValueError(f"无法识别的大小单位: {text!r}")
    return int(number) * mul


def parse_size(text: str) -> int:
    """解析大小, 返回字节数.

    接受无符号十六进制字节数、十进制字节数与带单位的十进制数, 如
    ``0x08000000``、``1024``、``4096M``、``123 MB`` 与 ``123 MiB``. 单位取
    SIZE_UNITS 的写法、其中单个字母或对应的 IEC 写法 (KiB、MiB 等), 单位后的
    B 可省略; 数字与单位之间允许空白. 无单位时按字节计.

    Raises:
        ValueError: 内容不是无符号正整数与单位的组合, 结果不是正数, 或单位
            无法识别.
    """
    s = text.strip()
    if not s:
        raise ValueError("大小不能为空")
    if s[:2].lower() == "0x":
        value = int(s, 16)
    else:
        value = _parse_decimal_size(s, text)
    if value <= 0:
        raise ValueError(f"大小必须为正数: {text!r}")
    return value


def fmt_instr_count(n: int) -> str:
    """把指令条数写成带 K/M/B 等后缀的三位小数形式."""
    nn = float(n)
    for idx, val in enumerate(_TRI_SPLIT):
        if nn < 1000:
            return f"{nn:.3f}{val}"
        nn /= 1000.0
    return f"{n:.3f}?"
