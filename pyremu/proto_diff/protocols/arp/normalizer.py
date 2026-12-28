# SPDX-LICENSE-IDENTIFIER: MIT
"""ARP 事件的归一化."""

from __future__ import annotations

from pyremu.proto_diff.event_log import FrameRecords
from pyremu.proto_diff.types import (
    TraceEvent,
    TraceNormalizer,
)

PROTOCOL = "arp"
FIELDS = ("oper", "sender_ip", "sender_mac", "target_ip", "target_mac")


class ArpNormalizer(TraceNormalizer):
    """按操作类型与地址记录 ARP 请求与应答."""

    protocol = PROTOCOL

    def normalize(
        self,
        records: FrameRecords,
    ) -> list[TraceEvent]:
        return [
            TraceEvent(
                direction=record.direction,
                protocol=PROTOCOL,
                kind="arp",
                fields=tuple((name, arp[name]) for name in FIELDS),
                record_seq=record.seq,
            )
            for record in records
            if (arp := _arp(record.output)) is not None
        ]


def _arp(meta: dict | None) -> dict | None:
    if meta is None:
        return None
    arp = meta.get("arp")
    return arp if isinstance(arp, dict) else None
