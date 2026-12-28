"""Ethernet/IP/transport 长度依赖恢复与校验和重算."""

from __future__ import annotations

from pyremu.basic_types import IntPair, IntTriple
from pyremu.proto_diff.consts import (
    ETH_HEADER_LEN,
    ETH_IPV4,
    ETH_IPV6,
    IPPROTO_ICMP,
    IPPROTO_ICMPV6,
    IPPROTO_TCP,
    IPPROTO_UDP,
    IPV4_MIN_HEADER_LEN,
    IPV6_HEADER_LEN,
    UDP_HEADER_LEN,
)
from pyremu.proto_diff.protocols.eth.fields import (
    ip_payload_end,
    ipv6_layout,
)
from pyremu.proto_diff.protocols.schema import load_protocol_schema
from pyremu.proto_diff.protocols.schema.locator import SchemaFieldLocator
from pyremu.proto_diff.protocols.schema.runtime import parse_layer
from pyremu.utils.checksum import checksum16
from pyremu.utils.type_aux.byte_seq import read_be

_IPV4_LOCATOR = SchemaFieldLocator("ethernet", "ipv4")
_IPV6_LOCATOR = SchemaFieldLocator("ethernet", "ipv6")
_UDP_LOCATOR = SchemaFieldLocator("ethernet", "udp")
_PROTOCOL_SCHEMAS = {
    IPPROTO_TCP: "tcp",
    IPPROTO_UDP: "udp",
    IPPROTO_ICMP: "icmpv4",
    IPPROTO_ICMPV6: "icmpv6",
}


def repair_ethernet_dependencies(
    original: bytes,
    frame: bytes,
) -> bytes:
    """按原帧恢复长度依赖并重算 IPv4/IPv6 与传输层校验和."""
    if len(frame) < ETH_HEADER_LEN or len(original) < ETH_HEADER_LEN:
        return frame
    data = bytearray(frame)
    ethertype = int.from_bytes(data[12:14], "big")
    _restore_lengths(original, data)
    if ethertype == ETH_IPV4:
        _repair_ipv4(data)
    elif ethertype == ETH_IPV6:
        _repair_ipv6(data)
    return bytes(data)


def _restore_lengths(
    original: bytes,
    data: bytearray,
) -> None:
    delta = len(data) - len(original)
    ethertype = int.from_bytes(data[12:14], "big")
    if ethertype != int.from_bytes(original[12:14], "big"):
        return
    if ethertype == ETH_IPV4:
        _restore_ipv4_lengths(original, data, delta)
    elif ethertype == ETH_IPV6:
        _restore_ipv6_lengths(original, data, delta)


def _restore_udp_length(
    original: bytes,
    data: bytearray,
    original_start: int,
    transport_start: int,
    transport_delta: int,
) -> None:
    if (
        len(original) < original_start + UDP_HEADER_LEN
        or len(data) < transport_start + UDP_HEADER_LEN
    ):
        return
    original_span = _UDP_LOCATOR.span(original, "length")
    data_span = _UDP_LOCATOR.span(bytes(data), "length")
    if original_span is None or data_span is None:
        return
    length = read_be(original, original_span[0], original_span[1])
    if length < UDP_HEADER_LEN:
        return
    length = min(length + transport_delta, 0xFFFF)
    offset, size = data_span
    data[offset : offset + size] = length.to_bytes(size, "big")


def _ipv4_ihls(
    original: bytes,
    data: bytearray,
) -> IntPair | None:
    start = ETH_HEADER_LEN
    if (
        len(original) < start + IPV4_MIN_HEADER_LEN
        or len(data) < start + IPV4_MIN_HEADER_LEN
    ):
        return None
    original_span = _IPV4_LOCATOR.span(original, "version_ihl")
    data_span = _IPV4_LOCATOR.span(bytes(data), "version_ihl")
    if original_span is None or data_span is None:
        return None
    original_byte = original[original_span[0]]
    data_byte = data[data_span[0]]
    if original_byte >> 4 != 4 or data_byte >> 4 != 4:
        return None
    original_ihl = (original_byte & 0x0F) * 4
    ihl = (data_byte & 0x0F) * 4
    if (
        original_ihl < IPV4_MIN_HEADER_LEN
        or ihl < IPV4_MIN_HEADER_LEN
        or start + original_ihl > len(original)
        or start + ihl > len(data)
    ):
        return None
    return original_ihl, ihl


def _restore_ipv4_lengths(
    original: bytes,
    data: bytearray,
    delta: int,
) -> None:
    ihls = _ipv4_ihls(original, data)
    if ihls is None:
        return
    original_ihl, ihl = ihls
    original_total = _IPV4_LOCATOR.span(original, "total_length")
    data_total = _IPV4_LOCATOR.span(bytes(data), "total_length")
    original_protocol = _IPV4_LOCATOR.span(original, "protocol")
    data_protocol = _IPV4_LOCATOR.span(bytes(data), "protocol")
    if (
        original_total is None
        or data_total is None
        or original_protocol is None
        or data_protocol is None
    ):
        return
    total = read_be(original, original_total[0], original_total[1])
    if (
        total < original_ihl
        or original[original_protocol[0]] != IPPROTO_UDP
        or data[data_protocol[0]] != IPPROTO_UDP
    ):
        return
    total = min(total + delta, 0xFFFF)
    offset, size = data_total
    data[offset : offset + size] = total.to_bytes(size, "big")
    _restore_udp_length(
        original,
        data,
        ETH_HEADER_LEN + original_ihl,
        ETH_HEADER_LEN + ihl,
        delta - (ihl - original_ihl),
    )


def _restore_ipv6_lengths(
    original: bytes,
    data: bytearray,
    delta: int,
) -> None:
    start = ETH_HEADER_LEN
    if (
        len(original) < start + IPV6_HEADER_LEN
        or len(data) < start + IPV6_HEADER_LEN
    ):
        return
    original_version = _IPV6_LOCATOR.span(original, "version_flow")
    data_version = _IPV6_LOCATOR.span(bytes(data), "version_flow")
    if (
        original_version is None
        or data_version is None
        or original[original_version[0]] >> 4 != 6
        or data[data_version[0]] >> 4 != 6
    ):
        return
    original_length = _IPV6_LOCATOR.span(original, "payload_length")
    data_length = _IPV6_LOCATOR.span(bytes(data), "payload_length")
    if original_length is None or data_length is None:
        return
    length = read_be(original, original_length[0], original_length[1])
    if length == 0:
        return
    length = min(length + delta, 0xFFFF)
    offset, size = data_length
    data[offset : offset + size] = length.to_bytes(size, "big")
    original_upper = _ipv6_upper(original)
    current_upper = _ipv6_upper(bytes(data))
    if (
        original_upper is None
        or current_upper is None
        or original_upper[0] != IPPROTO_UDP
        or current_upper[0] != IPPROTO_UDP
    ):
        return
    original_start = original_upper[1]
    transport_start = current_upper[1]
    transport_delta = (current_upper[2] - transport_start) - (
        original_upper[2] - original_start
    )
    _restore_udp_length(
        original,
        data,
        original_start,
        transport_start,
        transport_delta,
    )


def _ipv6_upper(
    frame: bytes | bytearray,
) -> IntTriple | None:
    """按协议定义跳过 IPv6 扩展头, 返回上层协议与传输层位置."""
    raw = bytes(frame)
    layout = ipv6_layout(raw)
    if layout is None:
        return None
    end = ip_payload_end(raw)
    if end is None:
        end = len(raw)
    return layout.protocol, layout.transport_start, end


def _repair_ipv4(data: bytearray) -> None:
    start = ETH_HEADER_LEN
    if len(data) < start + IPV4_MIN_HEADER_LEN:
        return
    raw = bytes(data)
    version_span = _IPV4_LOCATOR.span(raw, "version_ihl")
    if version_span is None:
        return
    version_byte = raw[version_span[0]]
    if version_byte >> 4 != 4:
        return
    ihl = (version_byte & 0x0F) * 4
    if ihl < IPV4_MIN_HEADER_LEN or start + ihl > len(data):
        return
    total_span = _IPV4_LOCATOR.span(raw, "total_length")
    protocol_span = _IPV4_LOCATOR.span(raw, "protocol")
    if total_span is None or protocol_span is None:
        return
    total_length = read_be(raw, total_span[0], total_span[1])
    end = start + total_length
    if total_length < ihl or end > len(data):
        end = len(data)
    _write_protocol_checksum(data, "ipv4", start, start + ihl)
    protocol = raw[protocol_span[0]]
    transport_start = start + ihl
    if end <= transport_start:
        return
    pseudo = (
        _ipv4_pseudo(data, transport_start, end, protocol)
        if protocol in (IPPROTO_TCP, IPPROTO_UDP)
        else b""
    )
    _repair_transport(
        data,
        transport_start,
        end,
        protocol,
        pseudo,
    )


def _repair_ipv6(data: bytearray) -> None:
    start = ETH_HEADER_LEN
    if len(data) < start + IPV6_HEADER_LEN:
        return
    raw = bytes(data)
    version_span = _IPV6_LOCATOR.span(raw, "version_flow")
    if version_span is None:
        return
    if raw[version_span[0]] >> 4 != 6:
        return
    upper = _ipv6_upper(raw)
    if upper is None:
        return
    protocol, transport_start, end = upper
    if end <= transport_start:
        return
    pseudo = (
        _ipv6_pseudo(data, transport_start, end, protocol)
        if protocol in (IPPROTO_TCP, IPPROTO_UDP, IPPROTO_ICMPV6)
        else b""
    )
    _repair_transport(
        data,
        transport_start,
        end,
        protocol,
        pseudo,
    )


def _ipv4_pseudo(
    data: bytearray,
    start: int,
    end: int,
    protocol: int,
) -> bytes:
    raw = bytes(data)
    src = _IPV4_LOCATOR.span(raw, "src")
    dst = _IPV4_LOCATOR.span(raw, "dst")
    if src is None or dst is None:
        return b""
    length = end - start
    return (
        raw[src[0] : src[0] + src[1]]
        + raw[dst[0] : dst[0] + dst[1]]
        + bytes((0, protocol))
        + (length & 0xFFFF).to_bytes(2, "big")
    )


def _ipv6_pseudo(
    data: bytearray,
    start: int,
    end: int,
    protocol: int,
) -> bytes:
    raw = bytes(data)
    src = _IPV6_LOCATOR.span(raw, "src")
    dst = _IPV6_LOCATOR.span(raw, "dst")
    if src is None or dst is None:
        return b""
    length = end - start
    return (
        raw[src[0] : src[0] + src[1]]
        + raw[dst[0] : dst[0] + dst[1]]
        + length.to_bytes(4, "big")
        + b"\x00\x00\x00"
        + bytes((protocol,))
    )


def _repair_transport(
    data: bytearray,
    start: int,
    end: int,
    protocol: int,
    pseudo: bytes,
) -> None:
    schema_name = _PROTOCOL_SCHEMAS.get(protocol)
    if schema_name is None:
        return
    _write_protocol_checksum(data, schema_name, start, end, pseudo)


def _write_protocol_checksum(
    data: bytearray,
    schema_name: str,
    start: int,
    end: int,
    pseudo: bytes = b"",
) -> None:
    schema = load_protocol_schema(schema_name)
    checksum = schema.checksum
    if checksum is None:
        return
    result = parse_layer(schema_name, bytes(data), start, end)
    span = result.field_spans.get(checksum.field)
    if span is None:
        return
    offset, stop = span
    size = stop - offset
    data[offset:stop] = b"\x00" * size
    value = checksum16(pseudo + bytes(data[start:end]))
    if value == 0 and checksum.replace_zero:
        value = checksum.replace_zero
    data[offset:stop] = value.to_bytes(size, "big")


__all__ = ["repair_ethernet_dependencies"]
