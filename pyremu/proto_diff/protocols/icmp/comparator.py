# SPDX-LICENSE-IDENTIFIER: MIT
"""ICMP 轨迹的语义比较."""

from __future__ import annotations

from pyremu.basic_types import ObjectQuad, ObjectValues
from pyremu.proto_diff.differential.compare import Mismatch
from pyremu.proto_diff.types import Comparator, TraceEvents

IcmpEntry = ObjectQuad
IcmpSignature = tuple[IcmpEntry, ...]
Icmpv6Entry = ObjectValues
Icmpv6Signature = tuple[Icmpv6Entry, ...]


class IcmpComparator(Comparator):
    """比较类型、代码、序号、负载长度与负载摘要, 不比较实现自选的标识."""

    protocol = "icmp"

    def compare(
        self,
        direction: str,
        expected: TraceEvents,
        actual: TraceEvents,
    ) -> list[Mismatch]:
        left = self._signature(expected)
        right = self._signature(actual)
        if left == right:
            return []
        return [Mismatch("icmp.sequence", direction, 0, left, right)]

    @staticmethod
    def _signature(events: TraceEvents) -> IcmpSignature:
        return tuple(
            (
                event.field("type"),
                event.field("code"),
                event.field("seq"),
                event.field("payload_sha256"),
                event.length,
            )
            for event in events
        )


class Icmpv6Comparator(Comparator):
    """比较 ICMPv6 类型、代码、标识、序号、目标、负载长度与负载摘要."""

    protocol = "icmpv6"

    def compare(
        self,
        direction: str,
        expected: TraceEvents,
        actual: TraceEvents,
    ) -> list[Mismatch]:
        left = self._v6_signature(expected)
        right = self._v6_signature(actual)
        if left == right:
            return []
        return [Mismatch("icmpv6.sequence", direction, 0, left, right)]

    @staticmethod
    def _v6_signature(events: TraceEvents) -> Icmpv6Signature:
        return tuple(
            (
                event.field("type"),
                event.field("code"),
                event.field("flags"),
                event.field("ident"),
                event.field("option_types"),
                event.field("options_length"),
                event.field("payload_sha256"),
                event.field("seq"),
                event.field("target"),
                event.length,
            )
            for event in events
        )


__all__ = ["IcmpComparator", "Icmpv6Comparator"]
