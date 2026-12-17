"""IEEE 802.15.4 MAC 帧解析; 字段定义位于 assets/yaml/protocols."""

from __future__ import annotations

from pyremu.proto_diff.protocols.schema import SchemaFrameParser

PROTOCOL = "ieee802154"
FIELDS = (
    "frame_type",
    "seq",
    "dest_pan",
    "dest_addr",
    "src_addr",
    "ack_request",
    "pan_compression",
    "payload_length",
)


class Ieee802154Parser(SchemaFrameParser):
    """按 YAML 协议定义解析 802.15.4 MAC 帧头."""

    def __init__(self) -> None:
        super().__init__(root=PROTOCOL, name=PROTOCOL)
