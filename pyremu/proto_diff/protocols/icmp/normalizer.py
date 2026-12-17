# SPDX-LICENSE-IDENTIFIER: MIT
"""ICMP 事件的归一化."""

from __future__ import annotations

from pyremu.proto_diff.event_log import FrameRecord
from pyremu.proto_diff.trace import TraceEvent, TraceNormalizer

PROTOCOL = "icmp"
FIELDS = ("code", "ident", "payload_length", "seq", "type")


class IcmpNormalizer(TraceNormalizer):
    """记录 ICMP 类型、代码、标识、序号与负载长度."""

    protocol = PROTOCOL

    def normalize(
        self,
        records: tuple[FrameRecord, ...],
    ) -> list[TraceEvent]:
        return [
            TraceEvent(
                direction=record.direction,
                protocol=PROTOCOL,
                kind="icmp",
                fields=tuple((name, icmp[name]) for name in FIELDS),
                length=icmp["payload_length"],
                record_seq=record.seq,
            )
            for record in records
            if (icmp := _icmp(record.output)) is not None
        ]


class Icmpv6Normalizer(TraceNormalizer):
    """记录 ICMPv6 类型、代码、标识、序号、目标与负载长度."""

    protocol = "icmpv6"

    def normalize(
        self,
        records: tuple[FrameRecord, ...],
    ) -> list[TraceEvent]:
        events: list[TraceEvent] = []
        for record in records:
            icmpv6 = _icmpv6(record.output)
            if icmpv6 is None:
                continue
            fields = (
                ("code", icmpv6["code"]),
                ("flags", icmpv6.get("flags", 0)),
                ("ident", icmpv6.get("ident", 0)),
                ("payload_length", icmpv6["payload_length"]),
                ("seq", icmpv6.get("seq", 0)),
                ("target", icmpv6.get("target", "")),
                ("type", icmpv6["type"]),
            )
            events.append(
                TraceEvent(
                    direction=record.direction,
                    protocol=self.protocol,
                    kind="icmpv6",
                    fields=fields,
                    length=icmpv6["payload_length"],
                    record_seq=record.seq,
                )
            )
        return events


def _icmpv6(meta: dict | None) -> dict | None:
    if meta is None:
        return None
    transport = meta.get("transport")
    if not isinstance(transport, dict):
        return None
    icmpv6 = transport.get("icmpv6")
    return icmpv6 if isinstance(icmpv6, dict) else None


def _icmp(meta: dict | None) -> dict | None:
    if meta is None:
        return None
    transport = meta.get("transport")
    if not isinstance(transport, dict):
        return None
    icmp = transport.get("icmp")
    return icmp if isinstance(icmp, dict) else None
