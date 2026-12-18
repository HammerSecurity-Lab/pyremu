# SPDX-LICENSE-IDENTIFIER: MIT
"""ARP 的固定定义."""

from __future__ import annotations

from pyremu.proto_diff.consts import ARP_HEADER_LEN, ETH_ARP

ARP_HTYPE_ETHERNET = 1
ARP_PTYPE_IPV4 = 0x0800
ARP_HLEN_ETHERNET = 6
ARP_PLEN_IPV4 = 4
ARP_OPER_REQUEST = 1
ARP_OPER_REPLY = 2

__all__ = [
    "ARP_HEADER_LEN",
    "ARP_HLEN_ETHERNET",
    "ARP_HTYPE_ETHERNET",
    "ARP_OPER_REPLY",
    "ARP_OPER_REQUEST",
    "ARP_PLEN_IPV4",
    "ARP_PTYPE_IPV4",
    "ETH_ARP",
]
