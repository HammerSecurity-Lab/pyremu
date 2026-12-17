"""UDP 头解析."""

from __future__ import annotations

from pyremu.proto_diff.protocols.schema import SchemaTransportParser
from pyremu.proto_diff.protocols.udp.constants import UDP_PROTOCOL


class UdpParser(SchemaTransportParser):
    """按 YAML 协议定义解析 UDP 头."""

    def __init__(self) -> None:
        super().__init__("udp", UDP_PROTOCOL, "udp", "udp")
