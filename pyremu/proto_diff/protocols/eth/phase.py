# SPDX-LICENSE-IDENTIFIER: MIT
"""Ethernet/IP 协议开始与结束阶段的结构变异."""

from __future__ import annotations

from collections.abc import Sequence

from pyremu.basic_types import NamedBytes
from pyremu.proto_diff.consts import ETH_IPV4, ETH_IPV6
from pyremu.proto_diff.protocols.eth.fields import (
    ethertype,
    ipv4_offset,
)
from pyremu.proto_diff.protocols.eth.fragment import fragment_state
from pyremu.proto_diff.protocols.schema.locator import SchemaFieldLocator
from pyremu.utils.type_aux.byte_seq import replace_byte

_IPV4_LOCATOR = SchemaFieldLocator("ethernet", "ipv4")
_IPV6_LOCATOR = SchemaFieldLocator("ethernet", "ipv6")
_IPV6_EXT_LOCATOR = SchemaFieldLocator("ethernet", "ipv6_ext")
_IPV6_FRAG_LOCATOR = SchemaFieldLocator("ethernet", "ipv6_fragment")
_IPV4_FRAGMENT_VALUES = (
    0x0000,
    0x2000,
    0x4000,
    0x6000,
    0x8000,
    0x2001,
    0x4001,
    0x1FFF,
    0xFFFF,
)
_IPV4_OPTION_PATTERNS = (
    ("nop", b"\x01\x01\x01\x00"),
    ("router_alert", b"\x94\x04\x00\x00"),
    ("unknown", b"\xfe\x04\x00\x00"),
    ("bad_len_zero", b"\x02\x00\x01\x00"),
    ("bad_len_one", b"\x02\x01\x01\x00"),
    ("bad_len_long", b"\x02\xff\x01\x00"),
    ("record_route_bad", b"\x07\x03\x04\xff"),
    ("timestamp_bad", b"\x44\x0f\xff\xff"),
    ("source_route_bad", b"\x83\x03\x04\xff"),
)


def is_ip_frame(frame: bytes) -> bool:
    """返回帧是否含可定位的 IPv4 或 IPv6 头."""
    return fragment_state(frame) is not None


def ip_phase(frame: bytes, index: int = 0) -> str | None:
    """按分片偏移与更多分片位区分首片、末片与非分片首帧."""
    state = fragment_state(frame)
    if state is None:
        return None
    if state.is_fragment:
        if state.is_first and not state.is_last:
            return "start"
        if state.is_last and not state.is_first:
            return "end"
        return None
    if index == 1:
        return "start"
    return None


def ip_mutations(
    frame: bytes,
    phase: str,
) -> Sequence[NamedBytes]:
    """返回 IP 头在指定阶段的结构变异候选."""
    kind = ethertype(frame)
    if kind == ETH_IPV4:
        return _ipv4_candidates(frame)
    if kind == ETH_IPV6:
        return _ipv6_candidates(frame)
    return []


def _ipv4_candidates(frame: bytes) -> Sequence[NamedBytes]:
    if ipv4_offset(frame) is None:
        return []
    version_span = _IPV4_LOCATOR.span(frame, "version_ihl")
    flags_span = _IPV4_LOCATOR.span(frame, "flags_word")
    ttl_span = _IPV4_LOCATOR.span(frame, "ttl")
    protocol_span = _IPV4_LOCATOR.span(frame, "protocol")
    dst_span = _IPV4_LOCATOR.span(frame, "dst")
    if (
        version_span is None
        or flags_span is None
        or ttl_span is None
        or protocol_span is None
        or dst_span is None
    ):
        return []
    raw = []
    version_offset = version_span[0]
    version_ihl = frame[version_offset]
    for ihl in range(16):
        new_byte = (version_ihl & 0xF0) | ihl
        if new_byte == version_ihl:
            continue
        raw.append(
            (
                f"ipv4.ihl={ihl}",
                replace_byte(frame, version_offset, new_byte),
            )
        )
    old_version = version_ihl >> 4
    for value in (0, 6, 15):
        if value == old_version:
            continue
        new_byte = (value << 4) | (version_ihl & 0x0F)
        raw.append(
            (
                f"ipv4.version={value}",
                replace_byte(frame, version_offset, new_byte),
            )
        )
    flags_offset, flags_size = flags_span
    old_fragment = int.from_bytes(
        frame[flags_offset : flags_offset + flags_size],
        "big",
    )
    for value in _IPV4_FRAGMENT_VALUES:
        if value == old_fragment:
            continue
        raw.append(
            (
                f"ipv4.fragment={value:#06x}",
                frame[:flags_offset]
                + value.to_bytes(flags_size, "big")
                + frame[flags_offset + flags_size :],
            )
        )
    for label, span, values in (
        ("ttl", ttl_span, (0, 1, 255)),
        ("protocol", protocol_span, (0, 1, 6, 17, 41, 58, 255)),
    ):
        offset = span[0]
        old = frame[offset]
        for value in values:
            if value == old:
                continue
            raw.append(
                (
                    f"ipv4.{label}={value}",
                    replace_byte(frame, offset, value),
                )
            )
    header_end = dst_span[0] + dst_span[1]
    raw.extend(_ipv4_option_candidates(frame, version_offset, header_end))
    return raw


def _ipv4_option_candidates(
    frame: bytes,
    version_offset: int,
    header_end: int,
) -> Sequence[NamedBytes]:
    version_ihl = frame[version_offset]
    if (version_ihl & 0x0F) != 5 or header_end > len(frame):
        return []
    ihl_byte = (version_ihl & 0xF0) | 6
    payload = frame[header_end:]
    raw = []
    for label, options in _IPV4_OPTION_PATTERNS:
        mutated = (
            frame[:version_offset]
            + bytes((ihl_byte,))
            + frame[version_offset + 1 : header_end]
            + options
            + payload
        )
        raw.append((f"ipv4.options={label}", mutated))
    return raw


def _ipv6_candidates(frame: bytes) -> Sequence[NamedBytes]:
    next_span = _IPV6_LOCATOR.span(frame, "next_header")
    hop_span = _IPV6_LOCATOR.span(frame, "hop_limit")
    dst_span = _IPV6_LOCATOR.span(frame, "dst")
    if next_span is None or hop_span is None or dst_span is None:
        return []
    raw = []
    for label, span, values in (
        ("hop_limit", hop_span, (0, 1, 255)),
        ("next_header", next_span, (0, 43, 44, 59, 60, 255)),
    ):
        offset = span[0]
        old = frame[offset]
        for value in values:
            if value == old:
                continue
            raw.append(
                (
                    f"ipv6.{label}={value}",
                    replace_byte(frame, offset, value),
                )
            )
    if _IPV6_FRAG_LOCATOR.span(frame, "fragment_field") is not None:
        raw.extend(_ipv6_fragment_candidates(frame))
    if _IPV6_EXT_LOCATOR.span(frame, "next_header") is not None:
        raw.extend(_ipv6_extension_header_candidates(frame))
    header_end = dst_span[0] + dst_span[1]
    raw.extend(
        _ipv6_insert_extension_candidates(frame, next_span[0], header_end)
    )
    return raw


def _ipv6_extension_header_candidates(
    frame: bytes,
) -> Sequence[NamedBytes]:
    next_span = _IPV6_EXT_LOCATOR.span(frame, "next_header")
    length_span = _IPV6_EXT_LOCATOR.span(frame, "hdr_ext_len")
    if next_span is None or length_span is None:
        return []
    raw = []
    length_offset = length_span[0]
    old_length = frame[length_offset]
    for value in (0, 1, 15, 255):
        if value == old_length:
            continue
        raw.append(
            (
                f"ipv6.ext.len={value}",
                replace_byte(frame, length_offset, value),
            )
        )
    next_offset = next_span[0]
    old_next = frame[next_offset]
    for value in (0, 6, 17, 43, 44, 58, 59, 60, 255):
        if value == old_next:
            continue
        raw.append(
            (
                f"ipv6.ext.next={value}",
                replace_byte(frame, next_offset, value),
            )
        )
    return raw


def _extension_chain(original_next: int, count: int) -> bytes:
    header = bytes((60, 0, 0, 0, 0, 0, 0, 0))
    return header * (count - 1) + bytes((original_next, 0, 0, 0, 0, 0, 0, 0))


def _ipv6_insert_extension_candidates(
    frame: bytes,
    next_offset: int,
    header_end: int,
) -> Sequence[NamedBytes]:
    original_next = frame[next_offset]
    payload = frame[header_end:]
    header = frame[:header_end]
    patterns = (
        (
            "hop_by_hop",
            0,
            bytes((original_next, 0, 1, 4, 0, 0, 0, 0)),
        ),
        (
            "destination",
            60,
            bytes((original_next, 0, 1, 4, 0, 0, 0, 0)),
        ),
        (
            "routing",
            43,
            bytes((original_next, 0, 2, 0, 0, 0, 0, 0)),
        ),
        (
            "fragment",
            44,
            bytes((original_next, 0, 0, 0, 0, 0, 0, 0x12)),
        ),
        (
            "bad_length",
            60,
            bytes((original_next, 255, 0, 0, 0, 0, 0, 0)),
        ),
        (
            "self_loop",
            60,
            bytes((60, 0, 0, 0, 0, 0, 0, 0)),
        ),
        (
            "chain",
            0,
            bytes((60, 0, 1, 4, 0, 0, 0, 0))
            + bytes((original_next, 0, 1, 4, 0, 0, 0, 0)),
        ),
        (
            "long_chain",
            60,
            _extension_chain(original_next, 32),
        ),
        (
            "bad_ext_truncated",
            60,
            bytes((original_next, 1, 0, 0, 0, 0, 0, 0)),
        ),
    )
    raw = []
    for label, next_header, ext in patterns:
        mutated = (
            header[:next_offset]
            + bytes((next_header,))
            + header[next_offset + 1 :]
            + ext
            + payload
        )
        raw.append((f"ipv6.ext.insert={label}", mutated))
    return raw


def _ipv6_fragment_candidates(
    frame: bytes,
) -> Sequence[NamedBytes]:
    field_span = _IPV6_FRAG_LOCATOR.span(frame, "fragment_field")
    next_span = _IPV6_FRAG_LOCATOR.span(frame, "next_header")
    if field_span is None or next_span is None:
        return []
    raw = []
    offset, size = field_span
    old = int.from_bytes(frame[offset : offset + size], "big")
    for value in (0x0000, 0x0001, 0x0008, 0xFFF9, 0xFFFF):
        if value == old:
            continue
        raw.append(
            (
                f"ipv6.fragment={value:#06x}",
                frame[:offset]
                + value.to_bytes(size, "big")
                + frame[offset + size :],
            )
        )
    next_offset = next_span[0]
    old_next = frame[next_offset]
    for value in (0, 6, 17, 43, 44, 58, 59, 60, 255):
        if value == old_next:
            continue
        raw.append(
            (
                f"ipv6.fragment_next={value}",
                replace_byte(frame, next_offset, value),
            )
        )
    return raw


__all__ = ["ip_mutations", "ip_phase", "is_ip_frame"]
