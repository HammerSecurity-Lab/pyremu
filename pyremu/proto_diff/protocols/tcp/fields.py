"""TCP 字段定位."""

from __future__ import annotations

from pyremu.proto_diff.fuzz.fields import register_field, Span
from pyremu.proto_diff.protocols.eth.fields import (
    ip_payload_end,
    register_transport_header,
    transport_offset,
)
from pyremu.proto_diff.protocols.tcp.constants import (
    TCP_DATA_OFFSET_OFFSET,
    TCP_HEADER_LEN,
    TCP_PROTOCOL,
)


def _tcp_span(frame: bytes, offset: int, size: int) -> Span | None:
    base = transport_offset(frame, TCP_PROTOCOL)
    if base is None or base + TCP_HEADER_LEN > len(frame):
        return None
    start = base + offset
    if start + size > len(frame):
        return None
    return start, size


def _tcp_options(frame: bytes) -> Span | None:
    base = transport_offset(frame, TCP_PROTOCOL)
    if base is None or base + TCP_HEADER_LEN > len(frame):
        return None
    header_length = (frame[base + TCP_DATA_OFFSET_OFFSET] >> 4) * 4
    if header_length <= TCP_HEADER_LEN or base + header_length > len(frame):
        return None
    return base + TCP_HEADER_LEN, header_length - TCP_HEADER_LEN


def _tcp_payload(frame: bytes) -> Span | None:
    base = transport_offset(frame, TCP_PROTOCOL)
    if base is None or base + TCP_HEADER_LEN > len(frame):
        return None
    header_length = (frame[base + TCP_DATA_OFFSET_OFFSET] >> 4) * 4
    if header_length < TCP_HEADER_LEN:
        return None
    start = base + header_length
    end = ip_payload_end(frame)
    if end is None:
        end = len(frame)
    if start >= end or start > len(frame):
        return None
    return start, min(end, len(frame)) - start


def tcp_header_end(frame: bytes) -> int | None:
    base = transport_offset(frame, TCP_PROTOCOL)
    if base is None or base + TCP_HEADER_LEN > len(frame):
        return None
    header_length = (frame[base + TCP_DATA_OFFSET_OFFSET] >> 4) * 4
    if TCP_HEADER_LEN <= header_length <= len(frame) - base:
        return base + header_length
    return base + TCP_HEADER_LEN


def register_fields() -> None:
    """登记 TCP 字段."""
    register_transport_header(TCP_PROTOCOL, tcp_header_end)
    register_field("tcp.src_port", lambda f: _tcp_span(f, 0, 2))
    register_field("tcp.dst_port", lambda f: _tcp_span(f, 2, 2))
    register_field("tcp.seq", lambda f: _tcp_span(f, 4, 4))
    register_field("tcp.ack", lambda f: _tcp_span(f, 8, 4))
    register_field("tcp.data_offset", lambda f: _tcp_span(f, 12, 1))
    register_field("tcp.flags", lambda f: _tcp_span(f, 13, 1))
    register_field("tcp.window", lambda f: _tcp_span(f, 14, 2))
    register_field("tcp.checksum", lambda f: _tcp_span(f, 16, 2))
    register_field("tcp.urgent", lambda f: _tcp_span(f, 18, 2))
    register_field("tcp.options", _tcp_options)
    register_field("tcp.payload", _tcp_payload)
