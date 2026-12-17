"""HCI ACL 与 L2CAP 头解析; 字段定义位于 assets/yaml/protocols."""

from __future__ import annotations

from pyremu.proto_diff.protocols.schema import (
    parse_protocol_chain,
    SchemaFrameParser,
)


def extract_hci(packet: bytes) -> dict:
    """解析一段 HCI 报文; 保留供调用方兼容使用的扁平元数据接口."""
    meta = parse_protocol_chain("hci", packet)
    meta.pop("length", None)
    return meta


class BleParser(SchemaFrameParser):
    """按 YAML 协议定义解析裸 HCI 报文."""

    def __init__(self) -> None:
        super().__init__(root="hci", name="ble")
