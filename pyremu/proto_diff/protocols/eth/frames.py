# SPDX-LICENSE-IDENTIFIER: MIT
"""以太网、IPv4 与 IPv6 基础帧构造辅助."""

from __future__ import annotations

from pyremu.proto_diff.protocols.schema import LayerEncoder

DEFAULT_DST_MAC = bytes.fromhex("020000000002")
DEFAULT_SRC_MAC = bytes.fromhex("020000000001")
DEFAULT_IPV4_SRC = 0x0A000001
DEFAULT_IPV4_DST = 0x0A000002
DEFAULT_IPV6_SRC = bytes.fromhex("00000000000000000000000000000001")
DEFAULT_IPV6_DST = bytes.fromhex("00000000000000000000000000000002")


def eth_header(
    dst: bytes,
    src: bytes,
    ethertype: int,
) -> bytes:
    """构造以太网首部."""
    return LayerEncoder("ethernet").encode(
        {
            "dst_mac": bytes(dst),
            "src_mac": bytes(src),
            "ethertype": ethertype,
        }
    )


def eth_ipv4(protocol: int, body: bytes) -> bytes:
    """构造以太网 + IPv4 报文."""
    ip = LayerEncoder("ipv4").encode(
        {
            "version": 4,
            "ihl": 20,
            "dscp_ecn": 0,
            "id": 1,
            "flags": 2,
            "frag_offset": 0,
            "ttl": 64,
            "protocol": protocol,
            "src": DEFAULT_IPV4_SRC.to_bytes(4, "big"),
            "dst": DEFAULT_IPV4_DST.to_bytes(4, "big"),
        },
        body,
    )
    return eth_header(DEFAULT_DST_MAC, DEFAULT_SRC_MAC, 0x0800) + ip


def ipv6_frame(
    next_header: int,
    body: bytes,
    *,
    hop_limit: int = 64,
    src: bytes | None = None,
    dst: bytes | None = None,
) -> bytes:
    """构造 Ethernet + IPv6 基础头 + 上层负载的帧."""
    source = DEFAULT_IPV6_SRC if src is None else bytes(src)
    destination = DEFAULT_IPV6_DST if dst is None else bytes(dst)
    ipv6 = LayerEncoder("ipv6").encode(
        {
            "version": 6,
            "traffic_class": 0,
            "flow_label": 0,
            "next_header": next_header,
            "hop_limit": hop_limit,
            "src": source,
            "dst": destination,
        },
        body,
    )
    return eth_header(DEFAULT_DST_MAC, DEFAULT_SRC_MAC, 0x86DD) + ipv6


__all__ = [
    "DEFAULT_DST_MAC",
    "DEFAULT_IPV4_DST",
    "DEFAULT_IPV4_SRC",
    "DEFAULT_IPV6_DST",
    "DEFAULT_IPV6_SRC",
    "DEFAULT_SRC_MAC",
    "eth_header",
    "eth_ipv4",
    "ipv6_frame",
]
