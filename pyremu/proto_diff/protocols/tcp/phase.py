# SPDX-LICENSE-IDENTIFIER: MIT
"""TCP 协议开始与结束阶段的结构变异."""

from __future__ import annotations

from collections.abc import Sequence

from pyremu.basic_types import IntPair, IntValues, NamedBytes
from pyremu.proto_diff.protocols.schema.locator import SchemaFieldLocator
from pyremu.proto_diff.protocols.tcp.consts import (
    TCP_FLAG_ACK,
    TCP_FLAG_FIN,
    TCP_FLAG_RST,
    TCP_FLAG_SYN,
    TCP_HEADER_LEN,
)
from pyremu.utils.type_aux.byte_seq import replace_byte

_LOCATOR = SchemaFieldLocator("ethernet", "tcp")
_START_FLAG_SETS = (0x03, 0x06, 0x07, 0x17, 0x12, 0x00, 0xFF)
_END_FLAG_SETS = (0x01, 0x05, 0x03, 0x07, 0x15, 0x39, 0x00, 0xFF)
_FLAG_EXTRA = (TCP_FLAG_FIN, TCP_FLAG_RST, TCP_FLAG_SYN, TCP_FLAG_ACK)
_TCP_WINDOWS = (0, 1, 0x8000, 0xFFFF)
_TCP_SEQ_VALUES = (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)
_OPTION_LENGTHS = (0, 1, 2, 255)

FlagValues = IntValues
OptionPosition = IntPair


def is_tcp_frame(frame: bytes) -> bool:
    """返回帧是否含可定位的 TCP 头."""
    return _LOCATOR.span(frame, "urgent_pointer") is not None


def tcp_phase(frame: bytes, index: int = 0) -> str | None:
    """返回 TCP 帧所属阶段: 握手阶段为 start, 关闭阶段为 end."""
    if not is_tcp_frame(frame):
        return None
    span = _LOCATOR.span(frame, "flags")
    if span is None:
        return None
    flags = frame[span[0]]
    if flags & TCP_FLAG_SYN:
        return "start"
    if flags & (TCP_FLAG_FIN | TCP_FLAG_RST):
        return "end"
    return None


def tcp_mutations(
    frame: bytes,
    phase: str,
) -> Sequence[NamedBytes]:
    """返回 TCP 在指定阶段的结构变异候选."""
    if not is_tcp_frame(frame):
        return []
    flags_span = _LOCATOR.span(frame, "flags")
    offset_span = _LOCATOR.span(frame, "offset_reserved")
    if flags_span is None or offset_span is None:
        return []
    raw = []
    flags_offset = flags_span[0]
    old_flags = frame[flags_offset]
    raw.extend(
        _byte_offsets(
            frame,
            flags_offset,
            _flag_values(phase, old_flags),
            "tcp.flags",
        )
    )
    raw.extend(_header_candidates(frame, offset_span[0]))
    raw.extend(_option_candidates(frame))
    raw.extend(_insert_option_candidates(frame, offset_span[0]))
    raw.extend(_sequence_candidates(frame))
    return raw


def _flag_values(phase: str, old_flags: int) -> FlagValues:
    base_values = _START_FLAG_SETS if phase == "start" else _END_FLAG_SETS
    values = list(base_values)
    values.extend(old_flags ^ flag for flag in _FLAG_EXTRA)
    values.append(old_flags | TCP_FLAG_FIN)
    values.append(old_flags | TCP_FLAG_RST)
    values.append(old_flags & ~TCP_FLAG_ACK)
    return tuple(values)


def _header_candidates(
    frame: bytes,
    offset: int,
) -> Sequence[NamedBytes]:
    raw = []
    old_offset = frame[offset]
    low = old_offset & 0x0F
    for value in range(16):
        new_offset = (value << 4) | low
        if new_offset == old_offset:
            continue
        raw.append(
            (
                f"tcp.data_offset={value}",
                replace_byte(frame, offset, new_offset),
            )
        )
    for low_value in (0x00, 0x07, 0x0F):
        if low_value == low:
            continue
        raw.append(
            (
                f"tcp.reserved={low_value:x}",
                replace_byte(
                    frame,
                    offset,
                    (old_offset & 0xF0) | low_value,
                ),
            )
        )
    return raw


def _option_candidates(
    frame: bytes,
) -> Sequence[NamedBytes]:
    span = _LOCATOR.span(frame, "options")
    if span is None or span[1] <= 0:
        return []
    start, size = span
    end = start + size
    raw = []
    options = frame[start:end]
    patterns = (
        ("eol", bytes(size)),
        ("ff", b"\xff" * size),
        ("mss_zero", bytes((2, 0)) * (size // 2) + bytes(size % 2)),
        ("nop", b"\x01" * size),
    )
    for label, data in patterns:
        raw.append((f"tcp.options={label}", frame[:start] + data + frame[end:]))
    for position, value in _malformed_option_positions(options):
        raw.append(
            (
                f"tcp.options.len@{position}={value}",
                replace_byte(frame, start + position, value),
            )
        )
    return raw


def _insert_option_candidates(
    frame: bytes,
    offset: int,
) -> Sequence[NamedBytes]:
    old_offset = frame[offset]
    urgent_span = _LOCATOR.span(frame, "urgent_pointer")
    if (old_offset >> 4) != 5 or urgent_span is None:
        return []
    header_end = urgent_span[0] + urgent_span[1]
    low = old_offset & 0x0F
    patterns = (
        ("mss", b"\x02\x04\x05\xb4"),
        ("sack_permitted", b"\x04\x02\x01\x01"),
        ("timestamp", b"\x08\x0a" + bytes(8) + b"\x01\x01"),
        ("bad_len_zero", b"\x02\x00\x01\x01"),
        ("mss_len_one", b"\x02\x01\x01\x01"),
        ("sack_len_short", b"\x05\x02\x01\x01"),
        ("timestamp_trunc", b"\x08\x02\x00\x00"),
        ("unknown", b"\xfe\x04\x00\x00"),
        ("unknown_len_zero", b"\xfe\x00\x01\x01"),
    )
    raw = []
    for label, options in patterns:
        data_offset = (TCP_HEADER_LEN + len(options)) // 4
        header = (
            frame[:offset]
            + bytes(((data_offset << 4) | low,))
            + frame[offset + 1 : header_end]
            + options
        )
        raw.append(
            (
                f"tcp.options.insert={label}",
                header + frame[header_end:],
            )
        )
    return raw


def _malformed_option_positions(options: bytes) -> Sequence[OptionPosition]:
    positions = []
    index = 0
    while index < len(options) and len(positions) < 8:
        kind = options[index]
        if kind == 0:
            break
        if kind == 1:
            index += 1
            continue
        if index + 1 >= len(options):
            break
        length = options[index + 1]
        for value in _OPTION_LENGTHS:
            if value == length:
                continue
            positions.append((index + 1, value))
        if length < 2 or index + length > len(options):
            index += 1
        else:
            index += length
    return positions


def _sequence_candidates(
    frame: bytes,
) -> Sequence[NamedBytes]:
    raw = []
    for label in ("seq", "ack"):
        span = _LOCATOR.span(frame, label)
        if span is None:
            continue
        offset, size = span
        old = int.from_bytes(frame[offset : offset + size], "big")
        for value in _TCP_SEQ_VALUES:
            if value == old:
                continue
            raw.append(
                (
                    f"tcp.{label}={value:#x}",
                    frame[:offset]
                    + value.to_bytes(size, "big")
                    + frame[offset + size :],
                )
            )
    window_span = _LOCATOR.span(frame, "window")
    if window_span is None:
        return raw
    offset, size = window_span
    old_window = int.from_bytes(frame[offset : offset + size], "big")
    for value in _TCP_WINDOWS:
        if value == old_window:
            continue
        raw.append(
            (
                f"tcp.window={value}",
                frame[:offset]
                + value.to_bytes(size, "big")
                + frame[offset + size :],
            )
        )
    return raw


def _byte_offsets(
    frame: bytes,
    offset: int,
    values: FlagValues,
    label: str,
) -> Sequence[NamedBytes]:
    old = frame[offset]
    seen: set[int] = set()
    raw = []
    for value in values:
        masked = value & 0xFF
        if masked == old or masked in seen:
            continue
        seen.add(masked)
        raw.append(
            (
                f"{label}={masked:#04x}",
                replace_byte(frame, offset, masked),
            )
        )
    return raw


__all__ = ["is_tcp_frame", "tcp_mutations", "tcp_phase"]
