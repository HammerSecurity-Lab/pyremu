# SPDX-LICENSE-IDENTIFIER: MIT
"""ICMP 与 ICMPv6 协议开始与结束阶段的结构变异."""

from __future__ import annotations

from collections.abc import Sequence

from pyremu.basic_types import IntValues, NamedBytes
from pyremu.proto_diff.protocols.schema.locator import SchemaFieldLocator
from pyremu.utils.type_aux.byte_seq import replace_byte

TypeValues = IntValues

_ICMP_LOCATOR = SchemaFieldLocator("ethernet", "icmpv4")
_ICMPV6_LOCATOR = SchemaFieldLocator("ethernet", "icmpv6")
_ICMP_TYPES = (0, 3, 4, 5, 8, 11, 12, 255)
_ICMPV6_TYPES = (0, 1, 2, 128, 129, 133, 134, 135, 136, 255)


def icmp_phase(frame: bytes, index: int = 0) -> str | None:
    """返回 ICMP 请求或应答帧所属阶段."""
    span = _ICMP_LOCATOR.span(frame, "type")
    if span is not None:
        return _phase_of(frame[span[0]], (8,), (0,))
    span = _ICMPV6_LOCATOR.span(frame, "type")
    if span is None:
        return None
    return _phase_of(frame[span[0]], (128, 133, 135), (129, 134, 136))


def _phase_of(
    icmp_type: int,
    start_types: TypeValues,
    end_types: TypeValues,
) -> str | None:
    if icmp_type in start_types:
        return "start"
    if icmp_type in end_types:
        return "end"
    return None


def icmp_mutations(
    frame: bytes,
    phase: str,
) -> Sequence[NamedBytes]:
    """返回 ICMP 头在指定阶段的结构变异候选."""
    raw = []
    for locator, prefix, types in (
        (_ICMP_LOCATOR, "icmp", _ICMP_TYPES),
        (_ICMPV6_LOCATOR, "icmpv6", _ICMPV6_TYPES),
    ):
        type_span = locator.span(frame, "type")
        code_span = locator.span(frame, "code")
        if type_span is None or code_span is None:
            continue
        raw.extend(
            _type_code_candidates(
                frame,
                type_span[0],
                code_span[0],
                prefix,
                types,
            )
        )
    raw.extend(_icmpv6_option_candidates(frame))
    return raw


def _icmpv6_option_candidates(
    frame: bytes,
) -> Sequence[NamedBytes]:
    span = _ICMPV6_LOCATOR.span(frame, "options")
    if span is None:
        return []
    start, size = span
    if size <= 0:
        return []
    end = start + size
    patterns = (
        ("len_zero", b"\x01\x00"),
        ("len_one", b"\x01\x01"),
        ("len_max", b"\x01\xff"),
        ("unknown_zero", b"\xfe\x00"),
        ("all_zero", b""),
    )
    raw = []
    for label, prefix in patterns:
        data = (prefix + bytes(size))[:size]
        if data == frame[start:end]:
            continue
        raw.append(
            (
                f"icmpv6.options={label}",
                frame[:start] + data + frame[end:],
            )
        )
    return raw


def _type_code_candidates(
    frame: bytes,
    type_offset: int,
    code_offset: int,
    prefix: str,
    types: TypeValues,
) -> Sequence[NamedBytes]:
    raw = []
    old_type = frame[type_offset]
    old_code = frame[code_offset]
    for value in types:
        if value == old_type:
            continue
        raw.append(
            (
                f"{prefix}.type={value}",
                replace_byte(frame, type_offset, value),
            )
        )
    for value in (0, 1, 2, 255):
        if value == old_code:
            continue
        raw.append(
            (
                f"{prefix}.code={value}",
                replace_byte(frame, code_offset, value),
            )
        )
    return raw


__all__ = ["icmp_mutations", "icmp_phase"]
