"""RFID 帧解析: 字段定义位于 assets/yaml/protocols."""

from __future__ import annotations

from pyremu.proto_diff.protocols.schema import SchemaFrameParser

PROTOCOL = "rfid"
FIELDS = ("flags", "command", "data_length")


class RfidParser(SchemaFrameParser):
    """按 YAML 协议定义解析 ISO 15693 帧公共前缀."""

    def __init__(self) -> None:
        super().__init__(root=PROTOCOL, name=PROTOCOL)
