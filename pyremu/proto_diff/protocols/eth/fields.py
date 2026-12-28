"""以太网与 IP 层的字段定位."""

from __future__ import annotations

from pyremu.proto_diff.consts import (
    ARP_HEADER_LEN,
    IPPROTO_IGMP,
    TRANSPORT_MIN_HEADER_LEN,
)
from pyremu.proto_diff.fuzz.fields import (
    register_field,
    register_field_root,
    register_protocol_matcher,
)
from pyremu.proto_diff.protocols.eth.types import Ipv6Layout
from pyremu.proto_diff.protocols.schema import load_protocol_schema
from pyremu.proto_diff.protocols.schema.locator import SchemaFieldLocator
from pyremu.proto_diff.protocols.schema.runtime import (
    LayerParser,
    parse_protocol_chain,
)
from pyremu.proto_diff.types import Span
from pyremu.utils.type_aux.byte_seq import read_be

ETHERNET_HEADER_SIZE = 14
ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_ARP = 0x0806
IPV4_MIN_HEADER_SIZE = 20
IPV6_HEADER_SIZE = 40
_ETH_LOCATOR = SchemaFieldLocator("ethernet", "ethernet")
_IPV4_LOCATOR = SchemaFieldLocator("ethernet", "ipv4")
_IPV6_LOCATOR = SchemaFieldLocator("ethernet", "ipv6")
_IPV6_FRAG_LOCATOR = SchemaFieldLocator("ethernet", "ipv6_fragment")
_IPV6_FIELDS = (
    ("version_flow", "version_flow"),
    ("payload_length", "payload_length"),
    ("next_header", "next_header"),
    ("hop_limit", "hop_limit"),
    ("src", "src"),
    ("dst", "dst"),
)
_IPV4_FIELDS = (
    ("version_ihl", "version_ihl"),
    ("dscp_ecn", "dscp_ecn"),
    ("length", "total_length"),
    ("id", "id"),
    ("flags", "flags_word"),
    ("frag_offset", "flags_word"),
    ("ttl", "ttl"),
    ("protocol", "protocol"),
    ("checksum", "checksum"),
    ("src", "src"),
    ("dst", "dst"),
    ("options", "options"),
    ("payload", "payload"),
)


def _transport_schema(protocol: int, is_ipv6: bool) -> str | None:
    schema = load_protocol_schema("ipv6" if is_ipv6 else "ipv4")
    if schema.next is None:
        return None
    return schema.next.mapping.get(protocol)


def transport_header_end(frame: bytes, protocol: int) -> int | None:
    """按协议定义返回传输层首部终点."""
    is_ipv6 = ethertype(frame) == ETHERTYPE_IPV6
    schema_name = _transport_schema(protocol, is_ipv6)
    if schema_name is not None:
        locator = SchemaFieldLocator("ethernet", schema_name)
        return locator.header_end(frame)
    if protocol == IPPROTO_IGMP:
        base = transport_offset(frame, protocol)
        if base is not None and base + TRANSPORT_MIN_HEADER_LEN <= len(frame):
            return base + TRANSPORT_MIN_HEADER_LEN
    return None


def ethertype(frame: bytes) -> int | None:
    span = _ETH_LOCATOR.span(frame, "ethertype")
    if span is None:
        return None
    return read_be(frame, span[0], span[1])


def ipv4_offset(frame: bytes) -> int | None:
    if ethertype(frame) != ETHERTYPE_IPV4:
        return None
    span = _IPV4_LOCATOR.span(frame, "version_ihl")
    if span is None:
        return None
    offset = span[0]
    ihl = (frame[offset] & 0x0F) * 4
    if ihl < IPV4_MIN_HEADER_SIZE or offset + ihl > len(frame):
        return None
    return offset


def ipv6_offset(frame: bytes) -> int | None:
    span = _IPV6_LOCATOR.span(frame, "version_flow")
    return None if span is None else span[0]


_IPV6_EXTENSION_LAYERS = ("ipv6_ext", "ipv6_fragment")
_IPV6_MAX_EXTENSION_HEADERS = 8


def ipv6_layout(frame: bytes) -> Ipv6Layout | None:
    """按协议定义解析 IPv6 扩展头链, 返回上层协议与扩展头区间."""
    base = ipv6_offset(frame)
    if base is None:
        return None
    result, env = LayerParser("ipv6", frame, base, len(frame)).parse()
    if result.values is None:
        return None
    extension_start = result.next_start
    start = extension_start
    limit = result.layer_end
    protocol = result.next_protocol
    protocol_number = int(env["next_header"])
    fragment_span: Span | None = None
    position = 0
    while protocol in _IPV6_EXTENSION_LAYERS:
        if position >= _IPV6_MAX_EXTENSION_HEADERS:
            return None
        layer = protocol
        result, env = LayerParser(layer, frame, start, limit).parse()
        if result.values is None:
            return None
        if layer == "ipv6_fragment":
            fragment_span = (start, result.next_start - start)
        protocol = result.next_protocol
        protocol_number = int(env["next_header"])
        start = result.next_start
        position += 1
    span = (
        (extension_start, start - extension_start)
        if start > extension_start
        else None
    )
    return Ipv6Layout(protocol_number, start, span, fragment_span)


def transport_offset(frame: bytes, protocol: int) -> int | None:
    ipv4 = ipv4_offset(frame)
    if ipv4 is not None:
        protocol_span = _IPV4_LOCATOR.span(frame, "protocol")
        version_span = _IPV4_LOCATOR.span(frame, "version_ihl")
        if protocol_span is None or version_span is None:
            return None
        if read_be(frame, protocol_span[0], protocol_span[1]) != protocol:
            return None
        ihl = (frame[version_span[0]] & 0x0F) * 4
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
        span = _IPV4_LOCATOR.span(frame, "total_length")
        if span is None:
            return None
        total = read_be(frame, span[0], span[1])
        if total < IPV4_MIN_HEADER_SIZE:
            return None
        return min(len(frame), base + total)
    base = ipv6_offset(frame)
    if base is None:
        return None
    span = _IPV6_LOCATOR.span(frame, "payload_length")
    if span is None:
        return None
    length = read_be(frame, span[0], span[1])
    return min(len(frame), base + IPV6_HEADER_SIZE + length)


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


def _ipv4_span(frame: bytes, field: str) -> Span | None:
    span = _IPV4_LOCATOR.span(frame, field)
    if span is None or (field in ("options", "payload") and span[1] <= 0):
        return None
    return span


def _ipv6_fragment(frame: bytes) -> Span | None:
    start_span = _IPV6_FRAG_LOCATOR.span(frame, "next_header")
    id_span = _IPV6_FRAG_LOCATOR.span(frame, "identification")
    if start_span is None or id_span is None:
        return None
    start = start_span[0]
    end = id_span[0] + id_span[1]
    return start, end - start


def _ipv6_fragment_offset(frame: bytes) -> Span | None:
    return _IPV6_FRAG_LOCATOR.span(frame, "fragment_field")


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
        version_span = _IPV4_LOCATOR.span(frame, "version_ihl")
        protocol_span = _IPV4_LOCATOR.span(frame, "protocol")
        if version_span is None or protocol_span is None:
            return None
        transport_start = ipv4 + (frame[version_span[0]] & 0x0F) * 4
        end = transport_header_end(
            frame,
            read_be(frame, protocol_span[0], protocol_span[1]),
        )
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


def _is_ethernet_frame(frame: bytes) -> bool:
    return parse_protocol_chain("ethernet", frame).get("status") != "unknown"


def register_fields() -> None:
    """登记以太网、IPv4 与 IPv6 字段."""
    for prefix in ("eth", "ipv4", "ipv6", "frame"):
        register_field_root(prefix, "ethernet")
    register_protocol_matcher("eth", _is_ethernet_frame)
    register_field("eth.dst", lambda f: _ETH_LOCATOR.span(f, "dst"))
    register_field("eth.src", lambda f: _ETH_LOCATOR.span(f, "src"))
    register_field(
        "eth.ethertype",
        lambda f: _ETH_LOCATOR.span(f, "ethertype"),
    )
    for label, field in _IPV4_FIELDS:
        register_field(
            f"ipv4.{label}",
            lambda frame, name=field: _ipv4_span(frame, name),
        )
    for label, field in _IPV6_FIELDS:
        register_field(
            f"ipv6.{label}",
            lambda frame, name=field: _IPV6_LOCATOR.span(frame, name),
        )
    register_field("ipv6.extension_headers", _ipv6_extensions)
    register_field("ipv6.fragment_header", _ipv6_fragment)
    register_field("ipv6.fragment_offset", _ipv6_fragment_offset)
    register_field("ipv6.payload", ipv6_payload_span)
    register_field("frame.header", header_span)
