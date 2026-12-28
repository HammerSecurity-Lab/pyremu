# SPDX-LICENSE-IDENTIFIER: MIT
"""ICMP 事件的归一化."""

from __future__ import annotations

from pyremu.proto_diff.event_log import FrameRecords
from pyremu.proto_diff.protocols.common import payload_digest
from pyremu.proto_diff.types import (
    TraceEvent,
    TraceNormalizer,
)

PROTOCOL = "icmp"
FIELDS = ("code", "ident", "payload_length", "seq", "type")


class IcmpNormalizer(TraceNormalizer):
    """记录 ICMP 类型、代码、标识、序号与负载长度."""

    protocol = PROTOCOL

    def normalize(
        self,
        records: FrameRecords,
    ) -> list[TraceEvent]:
        events: list[TraceEvent] = []
        for record in records:
            icmp = _icmp(record.output)
            if icmp is None:
                continue
            fields = tuple((name, icmp.get(name, 0)) for name in FIELDS)
            fields += (("payload_sha256", payload_digest(record, icmp)),)
            events.append(
                TraceEvent(
                    direction=record.direction,
                    protocol=PROTOCOL,
                    kind="icmp",
                    fields=fields,
                    length=icmp["payload_length"],
                    record_seq=record.seq,
                )
            )
        return events


class Icmpv6Normalizer(TraceNormalizer):
    """记录 ICMPv6 类型、代码、标识、序号、目标与负载长度."""

    protocol = "icmpv6"

    def normalize(
        self,
        records: FrameRecords,
    ) -> list[TraceEvent]:
        events: list[TraceEvent] = []
        for record in records:
            icmpv6 = _icmpv6(record.output)
            if icmpv6 is None:
                continue
            options = icmpv6.get("options", ())
            option_types = ",".join(
                f"{item['type']}:{item['length']}"
                for item in options
                if isinstance(item, dict)
            )
            fields = (
                ("code", icmpv6["code"]),
                ("flags", icmpv6.get("flags", 0)),
                ("ident", icmpv6.get("ident", 0)),
                ("option_types", option_types),
                ("options_length", icmpv6.get("options_length", 0)),
                ("payload_length", icmpv6["payload_length"]),
                ("payload_sha256", payload_digest(record, icmpv6)),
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
