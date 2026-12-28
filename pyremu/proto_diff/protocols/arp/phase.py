# SPDX-LICENSE-IDENTIFIER: MIT
"""ARP 协议开始阶段的结构变异."""

from __future__ import annotations

from collections.abc import Sequence

from pyremu.basic_types import NamedBytes
from pyremu.proto_diff.protocols.schema.locator import SchemaFieldLocator

_LOCATOR = SchemaFieldLocator("ethernet", "arp")
_ARP_OPER_VALUES = (0, 1, 2, 3, 0xFFFF)
_ARP_LENGTH_VALUES = (0, 1, 4, 6, 255)


def _replace(
    frame: bytes,
    offset: int,
    size: int,
    value: int,
) -> bytes:
    return frame[:offset] + value.to_bytes(size, "big") + frame[offset + size :]


def arp_phase(frame: bytes, index: int = 0) -> str | None:
    """返回 ARP 请求帧所属阶段; 应答帧不参与阶段变异."""
    span = _LOCATOR.span(frame, "oper")
    if span is None:
        return None
    offset, size = span
    if int.from_bytes(frame[offset : offset + size], "big") == 1:
        return "start"
    return None


def arp_mutations(
    frame: bytes,
    phase: str,
) -> Sequence[NamedBytes]:
    """返回 ARP 头在指定阶段的结构变异候选."""
    oper_span = _LOCATOR.span(frame, "oper")
    if oper_span is None:
        return []
    raw = []
    offset, size = oper_span
    old_oper = int.from_bytes(frame[offset : offset + size], "big")
    for value in _ARP_OPER_VALUES:
        if value == old_oper:
            continue
        raw.append(
            (
                f"arp.oper={value}",
                _replace(frame, offset, size, value),
            )
        )
    for label in ("hlen", "plen"):
        span = _LOCATOR.span(frame, label)
        if span is None:
            continue
        offset, size = span
        old = int.from_bytes(frame[offset : offset + size], "big")
        for value in _ARP_LENGTH_VALUES:
            if value == old:
                continue
            raw.append(
                (
                    f"arp.{label}={value}",
                    _replace(frame, offset, size, value),
                )
            )
    return raw


__all__ = ["arp_mutations", "arp_phase"]
