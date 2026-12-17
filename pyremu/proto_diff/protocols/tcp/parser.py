"""TCP 头解析."""

from __future__ import annotations

from pyremu.proto_diff.protocols.schema import SchemaTransportParser
from pyremu.proto_diff.protocols.tcp.constants import TCP_PROTOCOL


def tcp_from_meta(meta: dict | None) -> dict | None:
    """从帧解析元数据中取出 TCP 头."""
    if meta is None:
        return None
    transport = meta.get("transport")
    if not isinstance(transport, dict):
        return None
    tcp = transport.get("tcp")
    return tcp if isinstance(tcp, dict) else None


class TcpParser(SchemaTransportParser):
    """按 YAML 协议定义解析 TCP 头."""

    def __init__(self) -> None:
        super().__init__("tcp", TCP_PROTOCOL, "tcp", "tcp")
