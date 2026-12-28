"""L2CAP 事件的归一化."""

from __future__ import annotations

from pyremu.proto_diff.event_log import FrameRecord, FrameRecords
from pyremu.proto_diff.protocols.ble.consts import L2CAP_SIGNALING_CID
from pyremu.proto_diff.protocols.common import payload_digest
from pyremu.proto_diff.types import (
    TraceEvent,
    TraceNormalizer,
)

PROTOCOL = "l2cap"


class L2capNormalizer(TraceNormalizer):
    """按方向折算信令标识符, 数据 PDU 记录通道与载荷长度."""

    protocol = PROTOCOL

    def normalize(
        self,
        records: FrameRecords,
    ) -> list[TraceEvent]:
        base_ident = _base_idents(records)
        return [
            _event(record, l2cap, base_ident)
            for record in records
            if (l2cap := _l2cap(record.output)) is not None
        ]


def _base_idents(
    records: FrameRecords,
) -> dict[str, int]:
    base: dict[str, int] = {}
    for record in records:
        l2cap = _l2cap(record.output)
        if l2cap is None or l2cap.get("cid") != L2CAP_SIGNALING_CID:
            continue
        signaling = l2cap.get("signaling")
        if isinstance(signaling, dict):
            base.setdefault(record.direction, signaling["ident"])
    return base


def _event(
    record: FrameRecord,
    l2cap: dict,
    base_ident: dict[str, int],
) -> TraceEvent:
    cid = l2cap["cid"]
    signaling = l2cap.get("signaling")
    if cid == L2CAP_SIGNALING_CID and isinstance(signaling, dict):
        base = base_ident[record.direction]
        return TraceEvent(
            direction=record.direction,
            protocol=PROTOCOL,
            kind="signaling",
            fields=(
                ("cid", cid),
                ("code", signaling["code"]),
                ("ident", (signaling["ident"] - base) & 0xFF),
                ("parameter_length", signaling["length"]),
                ("payload_sha256", payload_digest(record, l2cap)),
            ),
            length=l2cap["payload_length"],
            record_seq=record.seq,
        )
    return TraceEvent(
        direction=record.direction,
        protocol=PROTOCOL,
        kind="data",
        fields=(
            ("cid", cid),
            ("length", l2cap["payload_length"]),
            ("payload_sha256", payload_digest(record, l2cap)),
        ),
        length=l2cap["payload_length"],
        record_seq=record.seq,
    )


def _l2cap(meta: dict | None) -> dict | None:
    if meta is None:
        return None
    l2cap = meta.get("l2cap")
    return l2cap if isinstance(l2cap, dict) else None
