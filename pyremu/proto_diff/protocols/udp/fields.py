"""UDP 字段定位."""

from __future__ import annotations

from pyremu.proto_diff.fuzz.fields import register_field, Span
from pyremu.proto_diff.protocols.eth.fields import (
    ip_payload_end,
    register_transport_header,
    transport_offset,
)
from pyremu.proto_diff.protocols.udp.constants import UDP_PROTOCOL

UDP_HEADER_SIZE = 8


def _udp(frame: bytes, offset: int, size: int) -> Span | None:
    base = transport_offset(frame, 17)
    if base is None or base + UDP_HEADER_SIZE > len(frame):
        return None
    start = base + offset
    if start + size > len(frame):
        return None
    return start, size


def _udp_payload(frame: bytes) -> Span | None:
    base = transport_offset(frame, 17)
    if base is None or base + UDP_HEADER_SIZE > len(frame):
        return None
    length = int.from_bytes(frame[base + 4 : base + 6], "big")
    if length < UDP_HEADER_SIZE:
        return None
    end = ip_payload_end(frame)
    start = base + UDP_HEADER_SIZE
    declared_end = base + length
    if end is None:
        end = len(frame)
    end = min(end, declared_end, len(frame))
    if start >= end:
        return None
    return start, end - start


def udp_header_end(frame: bytes) -> int | None:
    base = transport_offset(frame, UDP_PROTOCOL)
    if base is None or base + UDP_HEADER_SIZE > len(frame):
        return None
    return base + UDP_HEADER_SIZE


def register_fields() -> None:
    """登记 UDP 字段."""
    register_transport_header(UDP_PROTOCOL, udp_header_end)
    register_field("udp.src_port", lambda f: _udp(f, 0, 2))
    register_field("udp.dst_port", lambda f: _udp(f, 2, 2))
    register_field("udp.length", lambda f: _udp(f, 4, 2))
    register_field("udp.checksum", lambda f: _udp(f, 6, 2))
    register_field("udp.payload", _udp_payload)
