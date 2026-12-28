# SPDX-LICENSE-IDENTIFIER: MIT
"""TCP 帧构造辅助."""

from __future__ import annotations

from pyremu.proto_diff.protocols.eth.frames import (
    DEFAULT_IPV4_DST,
    DEFAULT_IPV4_SRC,
    eth_ipv4,
)
from pyremu.proto_diff.protocols.schema import LayerEncoder
from pyremu.proto_diff.protocols.tcp.consts import TCP_HEADER_LEN

DEFAULT_SRC_PORT = 1234
DEFAULT_DST_PORT = 5678


def tcp_frame(
    seq: int,
    ack: int,
    flags: int,
    payload: bytes = b"",
    *,
    window: int = 65535,
) -> bytes:
    """构造 IPv4 上的 TCP 帧."""
    length = TCP_HEADER_LEN + len(payload)
    pseudo = (
        DEFAULT_IPV4_SRC.to_bytes(4, "big")
        + DEFAULT_IPV4_DST.to_bytes(4, "big")
        + b"\x00\x06"
        + length.to_bytes(2, "big")
    )
    segment = LayerEncoder("tcp").encode(
        {
            "src_port": DEFAULT_SRC_PORT,
            "dst_port": DEFAULT_DST_PORT,
            "seq": seq,
            "ack": ack,
            "flags": flags,
            "window": window,
        },
        payload,
        pseudo,
    )
    return eth_ipv4(6, segment)


__all__ = ["DEFAULT_DST_PORT", "DEFAULT_SRC_PORT", "tcp_frame"]
