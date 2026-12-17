# SPDX-LICENSE-IDENTIFIER: MIT
"""ICMP 轨迹的语义比较."""

from __future__ import annotations

from pyremu.proto_diff.compare import Comparator, Mismatch
from pyremu.proto_diff.trace import TraceEvent


class IcmpComparator(Comparator):
    """比较类型、代码、序号与负载长度, 不比较实现自选的标识."""

    protocol = "icmp"

    def compare(
        self,
        direction: str,
        expected: tuple[TraceEvent, ...],
        actual: tuple[TraceEvent, ...],
    ) -> list[Mismatch]:
        left = _signature(expected)
        right = _signature(actual)
        if left == right:
            return []
        return [Mismatch("icmp.sequence", direction, 0, left, right)]


def _signature(
    events: tuple[TraceEvent, ...],
) -> tuple[tuple[object, object, object, object], ...]:
    return tuple(
        (
            event.field("type"),
            event.field("code"),
            event.field("seq"),
            event.length,
        )
        for event in events
    )


class Icmpv6Comparator(Comparator):
    """比较 ICMPv6 类型、代码、标识、序号、目标与负载长度."""

    protocol = "icmpv6"

    def compare(
        self,
        direction: str,
        expected: tuple[TraceEvent, ...],
        actual: tuple[TraceEvent, ...],
    ) -> list[Mismatch]:
        left = _v6_signature(expected)
        right = _v6_signature(actual)
        if left == right:
            return []
        return [Mismatch("icmpv6.sequence", direction, 0, left, right)]


def _v6_signature(
    events: tuple[TraceEvent, ...],
) -> tuple[tuple[object, ...], ...]:
    return tuple(
        (
            event.field("type"),
            event.field("code"),
            event.field("flags"),
            event.field("ident"),
            event.field("seq"),
            event.field("target"),
            event.length,
        )
        for event in events
    )
