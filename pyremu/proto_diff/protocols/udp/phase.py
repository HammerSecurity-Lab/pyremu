# SPDX-LICENSE-IDENTIFIER: MIT
"""UDP 协议开始阶段的结构变异."""

from __future__ import annotations

from collections.abc import Sequence

from pyremu.basic_types import NamedBytes
from pyremu.proto_diff.protocols.schema.locator import SchemaFieldLocator

_LOCATOR = SchemaFieldLocator("ethernet", "udp")


def udp_phase(frame: bytes, index: int = 0) -> str | None:
    """对 UDP 帧以首帧作为协议开始阶段."""
    return None if index != 1 or _LOCATOR.header_end(frame) is None else "start"


def udp_mutations(
    frame: bytes,
    phase: str,
) -> Sequence[NamedBytes]:
    """返回 UDP 头在指定阶段的结构变异候选."""
    raw = []
    for label in ("src_port", "dst_port"):
        span = _LOCATOR.span(frame, label)
        if span is None:
            continue
        offset, size = span
        old = int.from_bytes(frame[offset : offset + size], "big")
        for value in (0, 1, 53, 65535):
            if value == old:
                continue
            raw.append(
                (
                    f"udp.{label}={value}",
                    frame[:offset]
                    + value.to_bytes(size, "big")
                    + frame[offset + size :],
                )
            )
    return raw


__all__ = ["udp_mutations", "udp_phase"]
