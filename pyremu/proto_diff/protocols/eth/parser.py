"""以太网及其上层协议栈的解析入口; 字段定义位于 assets/yaml/protocols."""

from __future__ import annotations

from pyremu.proto_diff.protocols.schema import SchemaFrameParser


class EthParser(SchemaFrameParser):
    """按 YAML 协议定义解析 Ethernet, IPv4/IPv6 与传输层头."""

    def __init__(self) -> None:
        super().__init__(root="ethernet", name="eth")
