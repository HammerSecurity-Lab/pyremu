"""以太网与 IP 层的字段定位."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from pyremu.proto_diff.consts import (
    ARP_HEADER_LEN,
    IPPROTO_IGMP,
    TRANSPORT_MIN_HEADER_LEN,
)
from pyremu.proto_diff.fuzz.fields import register_field, Span

ETHERNET_HEADER_SIZE = 14
ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_ARP = 0x0806
IPV4_MIN_HEADER_SIZE = 20
IPV6_HEADER_SIZE = 40

TransportHeaderEnd = Callable[[bytes], int | None]
_TRANSPORT_HEADER_ENDS: dict[int, TransportHeaderEnd] = {}


def register_transport_header(
    protocol: int,
    handler: TransportHeaderEnd,
) -> None:
    """登记传输层协议的首部终点接口."""
    _TRANSPORT_HEADER_ENDS[protocol] = handler


def transport_header_end(frame: bytes, protocol: int) -> int | None:
    """调用登记接口返回传输层首部终点."""
    handler = _TRANSPORT_HEADER_ENDS.get(protocol)
    if handler is not None:
        return handler(frame)
    if protocol == IPPROTO_IGMP:
        base = transport_offset(frame, protocol)
        if base is not None and base + TRANSPORT_MIN_HEADER_LEN <= len(frame):
            return base + TRANSPORT_MIN_HEADER_LEN
    return None


def ethertype(frame: bytes) -> int | None:
    if len(frame) < ETHERNET_HEADER_SIZE:
        return None
    return int.from_bytes(frame[12:14], "big")


def ipv4_offset(frame: bytes) -> int | None:
    if ethertype(frame) != ETHERTYPE_IPV4 or len(frame) < 15:
        return None
    ihl = (frame[14] & 0x0F) * 4
    if ihl < IPV4_MIN_HEADER_SIZE or ETHERNET_HEADER_SIZE + ihl > len(frame):
        return None
    return ETHERNET_HEADER_SIZE


def ipv6_offset(frame: bytes) -> int | None:
    if ethertype(frame) != ETHERTYPE_IPV6:
        return None
    if len(frame) < ETHERNET_HEADER_SIZE + IPV6_HEADER_SIZE:
        return None
    return ETHERNET_HEADER_SIZE


_IPV6_EXTENSION_HEADERS = (0, 43, 60)
_IPV6_FRAGMENT_HEADER = 44
_IPV6_MAX_EXTENSION_HEADERS = 8


@dataclass(frozen=True)
class Ipv6Layout:
    """IPv6 扩展头解析得到的上下层位置."""

    protocol: int
    transport_start: int
    extension_span: Span | None
    fragment_span: Span | None


def ipv6_layout(frame: bytes) -> Ipv6Layout | None:
    """解析 IPv6 扩展头链, 返回上层协议与扩展头区间."""
    base = ipv6_offset(frame)
    if base is None:
        return None
    end = min(
        len(frame),
        base
        + IPV6_HEADER_SIZE
        + int.from_bytes(frame[base + 4 : base + 6], "big"),
    )
    cursor = base + IPV6_HEADER_SIZE
    start = cursor
    next_header = frame[base + 6]
    fragment_span: Span | None = None
    for _ in range(_IPV6_MAX_EXTENSION_HEADERS):
        if next_header == _IPV6_FRAGMENT_HEADER:
            if cursor + 8 > end:
                return None
            fragment_span = (cursor, 8)
            next_header = frame[cursor]
            cursor += 8
            continue
        if next_header not in _IPV6_EXTENSION_HEADERS:
            span = (start, cursor - start) if cursor > start else None
            return Ipv6Layout(next_header, cursor, span, fragment_span)
        if cursor + 2 > end:
            return None
        header_length = (frame[cursor + 1] + 1) * 8
        if cursor + header_length > end:
            return None
        next_header = frame[cursor]
        cursor += header_length
    return None


def transport_offset(frame: bytes, protocol: int) -> int | None:
    ipv4 = ipv4_offset(frame)
    if ipv4 is not None:
        if frame[ipv4 + 9] != protocol:
            return None
        ihl = (frame[ipv4] & 0x0F) * 4
        return ipv4 + ihl
    layout = ipv6_layout(frame)
    if layout is not None:
        if layout.protocol != protocol:
            return None
        return layout.transport_start
    return None


def ip_payload_end(frame: bytes) -> int | None:
    """返回 IP 负载的终点偏移; 没有 IP 头时返回 None."""
    base = ipv4_offset(frame)
    if base is not None:
        total = int.from_bytes(frame[base + 2 : base + 4], "big")
        if total < IPV4_MIN_HEADER_SIZE:
            return None
        return min(len(frame), base + total)
    base = ipv6_offset(frame)
    if base is None:
        return None
    if len(frame) < base + IPV6_HEADER_SIZE:
        return None
    length = int.from_bytes(frame[base + 4 : base + 6], "big")
    return min(len(frame), base + IPV6_HEADER_SIZE + length)


def ipv4_payload_span(frame: bytes) -> Span | None:
    """返回 IPv4 负载的字节区间."""
    base = ipv4_offset(frame)
    if base is None or len(frame) < base + 1:
        return None
    ihl = (frame[base] & 0x0F) * 4
    if ihl < IPV4_MIN_HEADER_SIZE or base + ihl > len(frame):
        return None
    end = ip_payload_end(frame)
    if end is None:
        end = len(frame)
    start = base + ihl
    if start >= end:
        return None
    return start, end - start


def ipv6_payload_span(frame: bytes) -> Span | None:
    """返回 IPv6 上层负载的字节区间, 跳过扩展头."""
    layout = ipv6_layout(frame)
    if layout is None:
        return None
    end = ip_payload_end(frame)
    if end is None:
        end = len(frame)
    start = layout.transport_start
    if start >= end:
        return None
    return start, end - start


def _span(frame: bytes, offset: int, size: int) -> Span | None:
    if offset < 0 or offset + size > len(frame):
        return None
    return offset, size


def _ipv4(frame: bytes, offset: int, size: int) -> Span | None:
    base = ipv4_offset(frame)
    if base is None:
        return None
    return _span(frame, base + offset, size)


def _ipv6(frame: bytes, offset: int, size: int) -> Span | None:
    base = ipv6_offset(frame)
    if base is None:
        return None
    return _span(frame, base + offset, size)


def _ipv4_options(frame: bytes) -> Span | None:
    base = ipv4_offset(frame)
    if base is None:
        return None
    ihl = (frame[base] & 0x0F) * 4
    if ihl <= IPV4_MIN_HEADER_SIZE or base + ihl > len(frame):
        return None
    return base + IPV4_MIN_HEADER_SIZE, ihl - IPV4_MIN_HEADER_SIZE


def _ipv6_fragment(frame: bytes) -> Span | None:
    layout = ipv6_layout(frame)
    return None if layout is None else layout.fragment_span


def _ipv6_fragment_offset(frame: bytes) -> Span | None:
    span = _ipv6_fragment(frame)
    if span is None:
        return None
    return _span(frame, span[0] + 2, 2)


def _ipv6_extensions(frame: bytes) -> Span | None:
    layout = ipv6_layout(frame)
    return None if layout is None else layout.extension_span


def header_span(frame: bytes) -> Span | None:
    """返回 Ethernet、网络层与传输层首部组成的字节区间."""
    kind = ethertype(frame)
    if kind is None:
        return None
    end = ETHERNET_HEADER_SIZE
    ipv4 = ipv4_offset(frame)
    if ipv4 is not None:
        transport_start = ipv4 + (frame[ipv4] & 0x0F) * 4
        end = transport_header_end(frame, frame[ipv4 + 9])
        if end is None:
            end = transport_start
    else:
        layout = ipv6_layout(frame)
        if layout is not None:
            end = transport_header_end(frame, layout.protocol)
            if end is None:
                end = layout.transport_start
        elif kind == ETHERTYPE_ARP:
            end = min(
                len(frame),
                ETHERNET_HEADER_SIZE + ARP_HEADER_LEN,
            )
    return 0, min(end, len(frame))


def register_fields() -> None:
    """登记以太网、IPv4 与 IPv6 字段."""
    register_field(
        "eth.dst",
        lambda f: _span(f, 0, 6) if len(f) >= ETHERNET_HEADER_SIZE else None,
    )
    register_field(
        "eth.src",
        lambda f: _span(f, 6, 6) if len(f) >= ETHERNET_HEADER_SIZE else None,
    )
    register_field("eth.ethertype", lambda f: _span(f, 12, 2))
    register_field("ipv4.version_ihl", lambda f: _ipv4(f, 0, 1))
    register_field("ipv4.dscp_ecn", lambda f: _ipv4(f, 1, 1))
    register_field("ipv4.length", lambda f: _ipv4(f, 2, 2))
    register_field("ipv4.id", lambda f: _ipv4(f, 4, 2))
    register_field("ipv4.flags", lambda f: _ipv4(f, 6, 2))
    register_field("ipv4.frag_offset", lambda f: _ipv4(f, 6, 2))
    register_field("ipv4.ttl", lambda f: _ipv4(f, 8, 1))
    register_field("ipv4.protocol", lambda f: _ipv4(f, 9, 1))
    register_field("ipv4.checksum", lambda f: _ipv4(f, 10, 2))
    register_field("ipv4.src", lambda f: _ipv4(f, 12, 4))
    register_field("ipv4.dst", lambda f: _ipv4(f, 16, 4))
    register_field("ipv4.options", _ipv4_options)
    register_field("ipv4.payload", ipv4_payload_span)
    register_field("ipv6.version_flow", lambda f: _ipv6(f, 0, 4))
    register_field("ipv6.payload_length", lambda f: _ipv6(f, 4, 2))
    register_field("ipv6.hop_limit", lambda f: _ipv6(f, 7, 1))
    register_field("ipv6.next_header", lambda f: _ipv6(f, 6, 1))
    register_field("ipv6.src", lambda f: _ipv6(f, 8, 16))
    register_field("ipv6.dst", lambda f: _ipv6(f, 24, 16))
    register_field("ipv6.extension_headers", _ipv6_extensions)
    register_field("ipv6.fragment_header", _ipv6_fragment)
    register_field("ipv6.fragment_offset", _ipv6_fragment_offset)
    register_field("ipv6.payload", ipv6_payload_span)
    register_field("frame.header", header_span)
