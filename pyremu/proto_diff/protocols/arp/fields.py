"""ARP 字段定位."""

from __future__ import annotations

from pyremu.proto_diff.fuzz.fields import register_field, Span
from pyremu.proto_diff.protocols.eth.fields import (
    ETHERNET_HEADER_SIZE,
    ethertype,
    ETHERTYPE_ARP,
)

ARP_HEADER_SIZE = 8


def _arp(frame: bytes, offset: int, size: int) -> Span | None:
    if ethertype(frame) != ETHERTYPE_ARP:
        return None
    base = ETHERNET_HEADER_SIZE
    if len(frame) < base + ARP_HEADER_SIZE:
        return None
    if frame[base + 4] != 6 or frame[base + 5] != 4:
        return None
    start = base + offset
    if start + size > len(frame):
        return None
    return start, size


def register_fields() -> None:
    """登记 ARP 字段."""
    register_field("arp.oper", lambda f: _arp(f, 6, 2))
    register_field("arp.sender_mac", lambda f: _arp(f, 8, 6))
    register_field("arp.sender_ip", lambda f: _arp(f, 14, 4))
    register_field("arp.target_mac", lambda f: _arp(f, 18, 6))
    register_field("arp.target_ip", lambda f: _arp(f, 24, 4))
