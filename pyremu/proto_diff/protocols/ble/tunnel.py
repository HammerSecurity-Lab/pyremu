"""HCI-over-Ethernet 隧道.

以太类型取实验值 ``0x88B5``，载荷为一个完整的 HCI 报文. 该隧道只承载
HCI 字节, 不引入 IP 与 TCP; 端点用原始以太帧收发.
"""

from __future__ import annotations

from pyremu.proto_diff.protocols.schema import SchemaFrameParser

HCI_TUNNEL_ETHERTYPE = 0x88B5
ETH_HEADER_LEN = 14


def build_frame(
    hci: bytes,
    dst_mac: bytes,
    src_mac: bytes,
) -> bytes:
    """把一段 HCI 报文封装为以太帧."""
    if len(dst_mac) != 6 or len(src_mac) != 6:
        raise ValueError("MAC 地址必须是 6 字节")
    return dst_mac + src_mac + HCI_TUNNEL_ETHERTYPE.to_bytes(2, "big") + hci


class HciTunnelParser(SchemaFrameParser):
    """按 YAML 协议定义解析 HCI-over-Ethernet 隧道帧."""

    def __init__(self) -> None:
        super().__init__(root="ble_tunnel", name="ble-tunnel")
