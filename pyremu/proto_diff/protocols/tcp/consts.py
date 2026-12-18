# SPDX-LICENSE-IDENTIFIER: MIT
"""TCP 头长度与标志位."""

from __future__ import annotations

from pyremu.proto_diff.consts import (
    IPPROTO_TCP,
    TCP_DATA_OFFSET_OFFSET,
    TCP_HEADER_LEN,
)

TCP_PROTOCOL = IPPROTO_TCP
TCP_FLAG_FIN = 0x01
TCP_FLAG_SYN = 0x02
TCP_FLAG_RST = 0x04
TCP_FLAG_ACK = 0x10

__all__ = [
    "TCP_DATA_OFFSET_OFFSET",
    "TCP_FLAG_ACK",
    "TCP_FLAG_FIN",
    "TCP_FLAG_RST",
    "TCP_FLAG_SYN",
    "TCP_HEADER_LEN",
    "TCP_PROTOCOL",
]
