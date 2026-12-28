# SPDX-LICENSE-IDENTIFIER: MIT
"""ICMP 与 ICMPv6 帧构造辅助."""

from __future__ import annotations

from pyremu.proto_diff.protocols.eth.frames import (
    DEFAULT_IPV6_DST,
    DEFAULT_IPV6_SRC,
    eth_ipv4,
    ipv6_frame,
)
from pyremu.proto_diff.protocols.schema import LayerEncoder


def icmp_frame(
    icmp_type: int,
    code: int,
    ident: int,
    seq: int,
    payload: bytes = b"",
) -> bytes:
    """构造 IPv4 上的 ICMP 帧."""
    icmp = LayerEncoder("icmpv4").encode(
        {
            "type": icmp_type,
            "code": code,
            "ident": ident,
            "seq": seq,
        },
        payload,
    )
    return eth_ipv4(1, icmp)


def icmpv6_echo_frame(
    icmp_type: int,
    code: int,
    ident: int,
    seq: int,
    payload: bytes = b"",
) -> bytes:
    """构造 IPv6 上的 ICMPv6 回显请求或应答帧."""
    pseudo = _ipv6_pseudo(8 + len(payload), DEFAULT_IPV6_SRC)
    body = LayerEncoder("icmpv6").encode(
        {
            "type": icmp_type,
            "code": code,
            "ident": ident,
            "seq": seq,
        },
        payload,
        pseudo,
    )
    return ipv6_frame(58, body)


def icmpv6_neighbor_frame(
    icmp_type: int,
    target: bytes,
    *,
    flags: int = 0,
    src: bytes | None = None,
    options: bytes = b"",
) -> bytes:
    """构造 ICMPv6 邻居请求或邻居通告帧."""
    if len(target) != 16:
        raise ValueError("邻居目标地址必须是 16 字节")
    source = DEFAULT_IPV6_SRC if src is None else bytes(src)
    pseudo = _ipv6_pseudo(24 + len(options), source)
    body = LayerEncoder("icmpv6").encode(
        {
            "type": icmp_type,
            "code": 0,
            "flags": flags if icmp_type == 136 else 0,
            "target": bytes(target),
        },
        options,
        pseudo,
    )
    return ipv6_frame(
        58,
        body,
        src=src,
    )


def _ipv6_pseudo(length: int, source: bytes) -> bytes:
    return (
        source
        + DEFAULT_IPV6_DST
        + length.to_bytes(4, "big")
        + b"\x00\x00\x00\x3a"
    )


__all__ = [
    "icmp_frame",
    "icmpv6_echo_frame",
    "icmpv6_neighbor_frame",
]
