"""UDP 事件的归一化."""

from __future__ import annotations

from pyremu.proto_diff.event_log import FrameRecords
from pyremu.proto_diff.protocols.common import payload_digest
from pyremu.proto_diff.types import (
    TraceEvent,
    TraceNormalizer,
)

PROTOCOL = "udp"


class UdpNormalizer(TraceNormalizer):
    """UDP: 记录端口与载荷长度."""

    protocol = PROTOCOL

    def normalize(
        self,
        records: FrameRecords,
    ) -> list[TraceEvent]:
        events: list[TraceEvent] = []
        for record in records:
            udp = _udp(record.output)
            if udp is None:
                continue
            events.append(
                TraceEvent(
                    direction=record.direction,
                    protocol=PROTOCOL,
                    kind="udp",
                    fields=(
                        ("dst_port", udp["dst_port"]),
                        ("length", udp["payload_length"]),
                        ("payload_sha256", payload_digest(record, udp)),
                        ("src_port", udp["src_port"]),
                    ),
                    length=udp["payload_length"],
                    record_seq=record.seq,
                )
            )
        return events


def _udp(meta: dict | None) -> dict | None:
    if meta is None:
        return None
    transport = meta.get("transport")
    if not isinstance(transport, dict):
        return None
    udp = transport.get("udp")
    return udp if isinstance(udp, dict) else None
