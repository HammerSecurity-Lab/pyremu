"""HCI-over-Ethernet 隧道端点: 在 Broker 与 HCI 报文之间转发."""

from __future__ import annotations

from dataclasses import dataclass

from pyremu.proto_diff.endpoint import Endpoint
from pyremu.proto_diff.protocols.ble.tunnel import (
    build_frame,
    ETH_HEADER_LEN,
    HCI_TUNNEL_ETHERTYPE,
)
from pyremu.sock.net_link import NetLink
from pyremu.utils.type_aux.byte_seq import read_be16


@dataclass(frozen=True)
class TunnelEndpointConfig:
    """HCI-over-Ethernet 隧道的端点参数."""

    src_mac: bytes
    dst_mac: bytes
    send_packets: tuple[bytes, ...] = ()
    expect: int = 0
    timeout_s: float = 2.0
    echo_acl: bool = False


class TunnelEndpoint(Endpoint):
    """在 Broker 与 HCI 报文之间转发隧道帧."""

    def __init__(self, config: TunnelEndpointConfig) -> None:
        self.config = config

    def _send_initial(self, link: NetLink) -> None:
        for packet in self.config.send_packets:
            link.send(
                build_frame(
                    packet,
                    dst_mac=self.config.dst_mac,
                    src_mac=self.config.src_mac,
                )
            )

    def _decode(self, frame: bytes) -> bytes | None:
        return tunnel_payload(frame)

    def _after_receive(
        self,
        link: NetLink,
        frame: bytes,
        payload: bytes,
    ) -> None:
        if self.config.echo_acl and payload[:1] == b"\x02":
            link.send(
                build_frame(
                    payload,
                    dst_mac=frame[6:12],
                    src_mac=frame[0:6],
                )
            )


def tunnel_payload(frame: bytes) -> bytes | None:
    """从隧道帧取出 HCI 报文; 非隧道帧返回 ``None``."""
    if len(frame) < ETH_HEADER_LEN:
        return None
    if read_be16(frame, 12) != HCI_TUNNEL_ETHERTYPE:
        return None
    return frame[ETH_HEADER_LEN:]
