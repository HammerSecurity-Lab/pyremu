"""ICMP 字段定位."""

from __future__ import annotations

from pyremu.proto_diff.fuzz.fields import register_field, Span
from pyremu.proto_diff.protocols.eth.fields import (
    ip_payload_end,
    register_transport_header,
    transport_offset,
)
from pyremu.proto_diff.protocols.icmp.constants import (
    ICMP_PROTOCOL,
    ICMPV6_ECHO_REPLY,
    ICMPV6_ECHO_REQUEST,
    ICMPV6_NEIGHBOR_ADVERT,
    ICMPV6_NEIGHBOR_HEADER_LEN,
    ICMPV6_NEIGHBOR_SOLICIT,
    ICMPV6_PROTOCOL,
)

ICMP_HEADER_SIZE = 8


def _icmp(frame: bytes, offset: int, size: int) -> Span | None:
    base = transport_offset(frame, 1)
    if base is None or base + ICMP_HEADER_SIZE > len(frame):
        return None
    start = base + offset
    if start + size > len(frame):
        return None
    return start, size


def _icmp_payload(frame: bytes) -> Span | None:
    base = transport_offset(frame, 1)
    if base is None or base + ICMP_HEADER_SIZE > len(frame):
        return None
    start = base + ICMP_HEADER_SIZE
    end = ip_payload_end(frame)
    if end is None:
        end = len(frame)
    end = min(end, len(frame))
    if start >= end:
        return None
    return start, end - start


def _icmpv6_base(frame: bytes) -> int | None:
    base = transport_offset(frame, ICMPV6_PROTOCOL)
    if base is None or base + ICMP_HEADER_SIZE > len(frame):
        return None
    return base


def _icmpv6_span(frame: bytes, offset: int, size: int) -> Span | None:
    base = _icmpv6_base(frame)
    if base is None:
        return None
    start = base + offset
    if start + size > len(frame):
        return None
    return start, size


def _icmpv6_echo_span(
    frame: bytes,
    offset: int,
    size: int,
) -> Span | None:
    base = _icmpv6_base(frame)
    if base is None:
        return None
    if frame[base] not in (ICMPV6_ECHO_REQUEST, ICMPV6_ECHO_REPLY):
        return None
    return _icmpv6_span(frame, offset, size)


def _icmpv6_neighbor_span(
    frame: bytes,
    offset: int,
    size: int,
) -> Span | None:
    base = _icmpv6_base(frame)
    if base is None:
        return None
    if frame[base] not in (
        ICMPV6_NEIGHBOR_SOLICIT,
        ICMPV6_NEIGHBOR_ADVERT,
    ):
        return None
    if base + ICMPV6_NEIGHBOR_HEADER_LEN > len(frame):
        return None
    start = base + offset
    if start + size > len(frame):
        return None
    return start, size


def _icmpv6_payload(frame: bytes) -> Span | None:
    base = _icmpv6_base(frame)
    if base is None:
        return None
    start = base + ICMP_HEADER_SIZE
    end = ip_payload_end(frame)
    if end is None:
        end = len(frame)
    end = min(end, len(frame))
    if start >= end:
        return None
    return start, end - start


def _icmpv6_options(frame: bytes) -> Span | None:
    base = _icmpv6_base(frame)
    if base is None or frame[base] not in (
        ICMPV6_NEIGHBOR_SOLICIT,
        ICMPV6_NEIGHBOR_ADVERT,
    ):
        return None
    if base + ICMPV6_NEIGHBOR_HEADER_LEN > len(frame):
        return None
    start = base + ICMPV6_NEIGHBOR_HEADER_LEN
    end = ip_payload_end(frame)
    if end is None:
        end = len(frame)
    end = min(end, len(frame))
    if start >= end:
        return None
    return start, end - start


def _icmp_header_end(frame: bytes, protocol: int) -> int | None:
    base = transport_offset(frame, protocol)
    if base is None or base + ICMP_HEADER_SIZE > len(frame):
        return None
    return base + ICMP_HEADER_SIZE


def icmp_header_end(frame: bytes) -> int | None:
    return _icmp_header_end(frame, ICMP_PROTOCOL)


def icmpv6_header_end(frame: bytes) -> int | None:
    return _icmp_header_end(frame, ICMPV6_PROTOCOL)


def register_fields() -> None:
    """登记 ICMP 与 ICMPv6 字段."""
    register_transport_header(ICMP_PROTOCOL, icmp_header_end)
    register_transport_header(ICMPV6_PROTOCOL, icmpv6_header_end)
    register_field("icmp.type", lambda f: _icmp(f, 0, 1))
    register_field("icmp.code", lambda f: _icmp(f, 1, 1))
    register_field("icmp.checksum", lambda f: _icmp(f, 2, 2))
    register_field("icmp.id", lambda f: _icmp(f, 4, 2))
    register_field("icmp.seq", lambda f: _icmp(f, 6, 2))
    register_field("icmp.payload", _icmp_payload)
    register_field("icmpv6.type", lambda f: _icmpv6_span(f, 0, 1))
    register_field("icmpv6.code", lambda f: _icmpv6_span(f, 1, 1))
    register_field("icmpv6.checksum", lambda f: _icmpv6_span(f, 2, 2))
    register_field(
        "icmpv6.id",
        lambda f: _icmpv6_echo_span(f, 4, 2),
    )
    register_field(
        "icmpv6.seq",
        lambda f: _icmpv6_echo_span(f, 6, 2),
    )
    register_field(
        "icmpv6.flags",
        lambda f: _icmpv6_neighbor_span(f, 4, 1),
    )
    register_field(
        "icmpv6.target",
        lambda f: _icmpv6_neighbor_span(f, 8, 16),
    )
    register_field("icmpv6.payload", _icmpv6_payload)
    register_field("icmpv6.options", _icmpv6_options)
