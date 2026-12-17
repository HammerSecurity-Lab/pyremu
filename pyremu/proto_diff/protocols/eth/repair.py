"""Ethernet/IP/transport 长度依赖恢复与校验和重算."""

from __future__ import annotations

from pyremu.proto_diff.consts import (
    ETH_HEADER_LEN,
    ETH_IPV4,
    ETH_IPV6,
    ICMP_HEADER_LEN,
    IPPROTO_ICMP,
    IPPROTO_ICMPV6,
    IPPROTO_TCP,
    IPPROTO_UDP,
    IPV4_MIN_HEADER_LEN,
    IPV6_HEADER_LEN,
    TCP_HEADER_LEN,
    UDP_HEADER_LEN,
)
from pyremu.utils.checksum import checksum16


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


def _ipv4_ihls(
    original: bytes,
    data: bytearray,
) -> tuple[int, int] | None:
    start = ETH_HEADER_LEN
    if len(original) < start + IPV4_MIN_HEADER_LEN:
        return None
    if len(data) < start + IPV4_MIN_HEADER_LEN:
        return None
    if original[start] >> 4 != 4 or data[start] >> 4 != 4:
        return None
    original_ihl = (original[start] & 0x0F) * 4
    ihl = (data[start] & 0x0F) * 4
    if original_ihl < IPV4_MIN_HEADER_LEN or ihl < IPV4_MIN_HEADER_LEN:
        return None
    if start + original_ihl > len(original) or start + ihl > len(data):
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
    start = ETH_HEADER_LEN
    total = int.from_bytes(original[start + 2 : start + 4], "big")
    if total < original_ihl:
        return
    total = min(total + delta, 0xFFFF)
    data[start + 2 : start + 4] = total.to_bytes(2, "big")
    if original[start + 9] != IPPROTO_UDP or data[start + 9] != IPPROTO_UDP:
        return
    original_start = start + original_ihl
    transport_start = start + ihl
    if (
        len(original) < original_start + UDP_HEADER_LEN
        or len(data) < transport_start + UDP_HEADER_LEN
    ):
        return
    length = int.from_bytes(
        original[original_start + 4 : original_start + 6],
        "big",
    )
    if length < UDP_HEADER_LEN:
        return
    length = min(length + delta, 0xFFFF)
    data[transport_start + 4 : transport_start + 6] = length.to_bytes(2, "big")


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
    if original[start] >> 4 != 6 or data[start] >> 4 != 6:
        return
    length = int.from_bytes(original[start + 4 : start + 6], "big")
    if length == 0:
        return
    length = min(length + delta, 0xFFFF)
    data[start + 4 : start + 6] = length.to_bytes(2, "big")
    original_upper = _ipv6_upper(original, start)
    current_upper = _ipv6_upper(bytes(data), start)
    if (
        original_upper is None
        or current_upper is None
        or original_upper[0] != IPPROTO_UDP
        or current_upper[0] != IPPROTO_UDP
    ):
        return
    original_start = original_upper[1]
    transport_start = current_upper[1]
    if (
        len(original) < original_start + UDP_HEADER_LEN
        or len(data) < transport_start + UDP_HEADER_LEN
    ):
        return
    udp_length = int.from_bytes(
        original[original_start + 4 : original_start + 6],
        "big",
    )
    if udp_length < UDP_HEADER_LEN:
        return
    udp_length = min(udp_length + delta, 0xFFFF)
    data[transport_start + 4 : transport_start + 6] = udp_length.to_bytes(
        2, "big"
    )


def _ipv6_upper(
    frame: bytes | bytearray,
    start: int,
) -> tuple[int, int, int] | None:
    """跳过 IPv6 扩展头, 返回上层协议、传输层起点与 IPv6 负载终点."""
    if len(frame) < start + IPV6_HEADER_LEN:
        return None
    payload_length = int.from_bytes(frame[start + 4 : start + 6], "big")
    end = min(start + IPV6_HEADER_LEN + payload_length, len(frame))
    cursor = start + IPV6_HEADER_LEN
    next_header = frame[start + 6]
    for _ in range(8):
        if next_header == 44:
            if cursor + 8 > end:
                return None
            next_header = frame[cursor]
            cursor += 8
            continue
        if next_header not in (0, 43, 60):
            return next_header, cursor, end
        if cursor + 2 > end:
            return None
        header_length = (frame[cursor + 1] + 1) * 8
        if cursor + header_length > end:
            return None
        next_header = frame[cursor]
        cursor += header_length
    return None


def _repair_ipv4(data: bytearray) -> None:
    start = ETH_HEADER_LEN
    if len(data) < start + IPV4_MIN_HEADER_LEN:
        return
    if data[start] >> 4 != 4:
        return
    ihl = (data[start] & 0x0F) * 4
    if ihl < IPV4_MIN_HEADER_LEN or start + ihl > len(data):
        return
    total_length = int.from_bytes(data[start + 2 : start + 4], "big")
    end = start + total_length
    if total_length < ihl or end > len(data):
        end = len(data)
    _write_checksum(
        data,
        start,
        start + ihl,
        start + 10,
    )
    protocol = data[start + 9]
    transport_start = start + ihl
    if end <= transport_start:
        return
    pseudo = (
        _ipv4_pseudo(
            data,
            start,
            transport_start,
            end,
            protocol,
        )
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
    if data[start] >> 4 != 6:
        return
    upper = _ipv6_upper(bytes(data), start)
    if upper is None:
        return
    protocol, transport_start, end = upper
    if end <= transport_start:
        return
    pseudo = (
        _ipv6_pseudo(
            data,
            start,
            transport_start,
            end,
            protocol,
        )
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
    ip_start: int,
    start: int,
    end: int,
    protocol: int,
) -> bytes:
    length = end - start
    return (
        bytes(data[ip_start + 12 : ip_start + 20])
        + bytes((0, protocol))
        + (length & 0xFFFF).to_bytes(2, "big")
    )


def _ipv6_pseudo(
    data: bytearray,
    ip_start: int,
    start: int,
    end: int,
    protocol: int,
) -> bytes:
    length = end - start
    return (
        bytes(data[ip_start + 8 : ip_start + 24])
        + bytes(data[ip_start + 24 : ip_start + 40])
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
    length = end - start
    if protocol == IPPROTO_TCP:
        if length < TCP_HEADER_LEN:
            return
        _write_checksum(
            data,
            start,
            end,
            start + 16,
            pseudo,
        )
        return
    if protocol == IPPROTO_UDP:
        if length < UDP_HEADER_LEN:
            return
        value = _segment_checksum(
            data,
            start,
            end,
            start + 6,
            pseudo,
        )
        if value == 0:
            value = 0xFFFF
        data[start + 6 : start + 8] = value.to_bytes(2, "big")
        return
    if protocol in (IPPROTO_ICMP, IPPROTO_ICMPV6):
        if length < ICMP_HEADER_LEN:
            return
        _write_checksum(
            data,
            start,
            end,
            start + 2,
            pseudo,
        )


def _write_checksum(
    data: bytearray,
    start: int,
    end: int,
    checksum_offset: int,
    pseudo: bytes = b"",
) -> None:
    value = _segment_checksum(
        data,
        start,
        end,
        checksum_offset,
        pseudo,
    )
    data[checksum_offset : checksum_offset + 2] = value.to_bytes(2, "big")


def _segment_checksum(
    data: bytearray,
    start: int,
    end: int,
    checksum_offset: int,
    pseudo: bytes,
) -> int:
    data[checksum_offset : checksum_offset + 2] = b"\x00\x00"
    segment = bytes(data[start:end])
    return checksum16(pseudo + segment)


__all__ = ["repair_ethernet_dependencies"]
