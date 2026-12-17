"""LoRaWAN PHYPayload 解析; 字段定义位于 assets/yaml/protocols."""

from __future__ import annotations

from pyremu.proto_diff.protocols.schema import SchemaFrameParser

PROTOCOL = "lorawan"
FIELDS = (
    "mtype",
    "major",
    "dev_addr",
    "fcnt",
    "fport",
    "payload_length",
    "mic",
)


class LorawanParser(SchemaFrameParser):
    """按 YAML 协议定义解析 LoRaWAN 入网与数据帧; 不校验 MIC 内容."""

    def __init__(self) -> None:
        super().__init__(root=PROTOCOL, name=PROTOCOL)
