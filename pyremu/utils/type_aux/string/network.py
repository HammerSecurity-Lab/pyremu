#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""网络地址与标识文本格式化辅助."""


def uuid_text(raw: bytes) -> str:
    """把 16 字节标识按其自然分段写成带连字符的十六进制文本."""
    text = raw.hex()
    parts = (text[:8], text[8:12], text[12:16], text[16:20], text[20:])
    return "-".join(parts)


def fmt_mac(raw: bytes) -> str:
    """把 6 字节写成 ``aa:bb:cc:dd:ee:ff`` 形式."""
    return raw.hex(":")


def fmt_ipv4(raw: bytes) -> str:
    """把 4 字节写成点分十进制形式."""
    return f"{raw[0]}.{raw[1]}.{raw[2]}.{raw[3]}"


def fmt_ipv6(raw: bytes) -> str:
    """把 16 字节写成八组四位十六进制形式."""
    parts = [raw[index : index + 2].hex() for index in range(0, 16, 2)]
    return ":".join(parts)
