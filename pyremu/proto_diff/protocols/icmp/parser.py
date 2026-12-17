"""ICMP 与 ICMPv6 头解析."""

from __future__ import annotations

from pyremu.proto_diff.protocols.icmp.constants import (
    ICMP_PROTOCOL,
    ICMPV6_PROTOCOL,
)
from pyremu.proto_diff.protocols.schema import SchemaTransportParser


class IcmpParser(SchemaTransportParser):
    """按 YAML 协议定义解析 ICMP 固定头."""

    def __init__(self) -> None:
        super().__init__("icmpv4", ICMP_PROTOCOL, "icmp", "icmp")


class Icmpv6Parser(SchemaTransportParser):
    """按 YAML 协议定义解析 ICMPv6 固定头与变体字段."""

    def __init__(self) -> None:
        super().__init__(
            "icmpv6",
            ICMPV6_PROTOCOL,
            "icmpv6",
            "icmpv6",
        )
