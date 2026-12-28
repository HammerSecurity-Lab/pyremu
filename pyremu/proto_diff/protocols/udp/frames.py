# SPDX-LICENSE-IDENTIFIER: MIT
"""UDP 帧构造辅助."""

from __future__ import annotations

from pyremu.proto_diff.protocols.eth.frames import (
    DEFAULT_IPV4_DST,
    DEFAULT_IPV4_SRC,
    DEFAULT_IPV6_DST,
    DEFAULT_IPV6_SRC,
    eth_ipv4,
    ipv6_frame,
)
from pyremu.proto_diff.protocols.schema import LayerEncoder

DEFAULT_SRC_PORT = 1111
DEFAULT_DST_PORT = 2222


def udp_frame(
    payload: bytes = b"abc",
    *,
    src_port: int = DEFAULT_SRC_PORT,
    dst_port: int = DEFAULT_DST_PORT,
) -> bytes:
    """构造 IPv4 上的 UDP 帧."""
    length = 8 + len(payload)
    pseudo = (
        DEFAULT_IPV4_SRC.to_bytes(4, "big")
        + DEFAULT_IPV4_DST.to_bytes(4, "big")
        + b"\x00\x11"
        + length.to_bytes(2, "big")
    )
    segment = LayerEncoder("udp").encode(
        {"src_port": src_port, "dst_port": dst_port},
        payload,
        pseudo,
    )
    return eth_ipv4(17, segment)


def udp6_frame(payload: bytes = b"abc") -> bytes:
    """构造 IPv6 上的 UDP 帧."""
    length = 8 + len(payload)
    pseudo = (
        DEFAULT_IPV6_SRC
        + DEFAULT_IPV6_DST
        + length.to_bytes(4, "big")
        + b"\x00\x00\x00\x11"
    )
    segment = LayerEncoder("udp").encode(
        {"src_port": DEFAULT_SRC_PORT, "dst_port": DEFAULT_DST_PORT},
        payload,
        pseudo,
    )
    return ipv6_frame(17, segment)


__all__ = [
    "DEFAULT_DST_PORT",
    "DEFAULT_SRC_PORT",
    "udp6_frame",
    "udp_frame",
]
