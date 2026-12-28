"""HCI-over-Ethernet 隧道.

以太类型取实验值 ``0x88B5``，载荷为一个完整的 HCI 报文. 该隧道只承载
HCI 字节, 不引入 IP 与 TCP; 端点用原始以太帧收发.
"""

from __future__ import annotations

from pyremu.proto_diff.protocols.ble.consts import HCI_TUNNEL_ETHERTYPE
from pyremu.proto_diff.protocols.schema import (
    LayerEncoder,
    SchemaFrameParser,
)
from pyremu.proto_diff.protocols.schema.locator import SchemaFieldLocator

_LOCATOR = SchemaFieldLocator("ble_tunnel", "ble_tunnel")


def build_frame(
    hci: bytes,
    dst_mac: bytes,
    src_mac: bytes,
) -> bytes:
    """把一段 HCI 报文封装为以太帧."""
    if len(dst_mac) != 6 or len(src_mac) != 6:
        raise ValueError("MAC 地址必须是 6 字节")
    return LayerEncoder("ble_tunnel").encode(
        {
            "dst_mac": bytes(dst_mac),
            "src_mac": bytes(src_mac),
            "ethertype": HCI_TUNNEL_ETHERTYPE,
        },
        hci,
    )


def is_tunnel_frame(frame: bytes) -> bool:
    """判断帧是否为 HCI-over-Ethernet 隧道帧."""
    ethertype_span = _LOCATOR.span(frame, "ethertype")
    if ethertype_span is None:
        return False
    offset, size = ethertype_span
    return (
        int.from_bytes(frame[offset : offset + size], "big")
        == HCI_TUNNEL_ETHERTYPE
    )


def tunnel_payload(frame: bytes) -> bytes | None:
    """从隧道帧取出 HCI 报文; 非隧道帧返回 ``None``."""
    if not is_tunnel_frame(frame):
        return None
    payload_span = _LOCATOR.span(frame, "payload")
    if payload_span is None:
        return None
    offset, size = payload_span
    return frame[offset : offset + size]


class HciTunnelParser(SchemaFrameParser):
    """按 YAML 协议定义解析 HCI-over-Ethernet 隧道帧."""

    def __init__(self) -> None:
        super().__init__(root="ble_tunnel", name="ble-tunnel")
