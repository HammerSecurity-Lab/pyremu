"""ICMP 错误报文引用负载的协议解析参数."""

from __future__ import annotations

from dataclasses import dataclass

from pyremu.proto_diff.consts import IPPROTO_ICMP, IPPROTO_ICMPV6


@dataclass(frozen=True, slots=True)
class QuotedIcmpSpec:
    ip_schema: str
    protocol_field: str
    transport_protocol: int
    transport_schema: str


ICMPV4_QUOTED_SPEC = QuotedIcmpSpec(
    "ipv4",
    "protocol",
    IPPROTO_ICMP,
    "icmpv4",
)
ICMPV6_QUOTED_SPEC = QuotedIcmpSpec(
    "ipv6",
    "next_header",
    IPPROTO_ICMPV6,
    "icmpv6",
)

__all__ = ["ICMPV4_QUOTED_SPEC", "ICMPV6_QUOTED_SPEC", "QuotedIcmpSpec"]
