"""ICMP 与 ICMPv6 头解析."""

from __future__ import annotations

from pyremu.proto_diff.protocols.icmp.consts import (
    ICMP_PROTOCOL,
    ICMPV6_PROTOCOL,
)
from pyremu.proto_diff.protocols.schema import SchemaTransportParser

ICMPV6_NEIGHBOR_TYPES = (135, 136)


def parse_nd_options(
    frame: bytes,
    start: int,
    length: int,
) -> list[dict]:
    """解析 ICMPv6 邻居发现选项链; 选项长度以 8 字节为单位."""
    options: list[dict] = []
    end = min(len(frame), start + max(length, 0))
    cursor = start
    while cursor + 2 <= end:
        option_type = frame[cursor]
        units = frame[cursor + 1]
        if units == 0:
            break
        option_length = units * 8
        if cursor + option_length > end:
            break
        options.append(
            {
                "type": option_type,
                "length": option_length,
                "data": frame[cursor + 2 : cursor + option_length].hex(),
            }
        )
        cursor += option_length
    return options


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
