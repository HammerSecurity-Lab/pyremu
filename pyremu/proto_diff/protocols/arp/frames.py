# SPDX-LICENSE-IDENTIFIER: MIT
"""ARP 帧构造辅助."""

from __future__ import annotations

from pyremu.proto_diff.protocols.eth.frames import (
    DEFAULT_DST_MAC,
    DEFAULT_SRC_MAC,
    eth_header,
)
from pyremu.proto_diff.protocols.schema import LayerEncoder


def arp_frame(
    oper: int,
    sha: bytes,
    spa: str,
    tha: bytes,
    tpa: str,
) -> bytes:
    """构造以太网 ARP 请求或应答帧."""
    arp = LayerEncoder("arp").encode(
        {
            "oper": oper,
            "sender_mac": bytes(sha),
            "sender_ip": spa,
            "target_mac": bytes(tha),
            "target_ip": tpa,
        }
    )
    return eth_header(DEFAULT_DST_MAC, DEFAULT_SRC_MAC, 0x0806) + arp


__all__ = ["arp_frame"]
