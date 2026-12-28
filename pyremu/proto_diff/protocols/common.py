"""按记录字段归一化与严格比较的通用实现."""

from __future__ import annotations

import base64

from pyremu.basic_types import StrValues
from pyremu.crypto import sha256_hex
from pyremu.proto_diff.differential.compare import StrictComparator
from pyremu.proto_diff.event_log import FrameRecord, FrameRecords
from pyremu.proto_diff.types import (
    TraceEvent,
    TraceNormalizer,
)
from pyremu.utils.cast import cast_int, cast_str


def payload_bytes(
    record: FrameRecord,
    info: dict,
) -> bytes | None:
    """从捕获的整帧中取出传输层负载; 未捕获或区间非法时返回 None."""
    output = record.output
    if not output:
        return None
    try:
        encoded = cast_str(output.get("payload_b64"))
        offset = cast_int(info.get("payload_offset"))
        length = cast_int(info.get("payload_length"))
    except ValueError:
        return None
    raw = base64.b64decode(encoded)
    if length < 0 or offset + length > len(raw):
        return None
    return raw[offset : offset + length]


def payload_digest(record: FrameRecord, info: dict) -> str | None:
    """传输层负载的 SHA-256; 未捕获负载时返回 None."""
    payload = payload_bytes(record, info)
    return None if payload is None else sha256_hex(payload)


class RecordFieldNormalizer(TraceNormalizer):
    """从记录元数据的指定键取出字段并生成轨迹事件."""

    def __init__(
        self,
        protocol: str,
        kind: str,
        key: str,
        fields: StrValues,
    ) -> None:
        self.protocol = protocol
        self.kind = kind
        self.key = key
        self.fields = fields

    def normalize(
        self,
        records: FrameRecords,
    ) -> list[TraceEvent]:
        return [
            TraceEvent(
                direction=record.direction,
                protocol=self.protocol,
                kind=self.kind,
                fields=tuple((name, data[name]) for name in self.fields),
                record_seq=record.seq,
            )
            for record in records
            if (data := self._meta(record.output, self.key)) is not None
        ]

    @staticmethod
    def _meta(meta: dict | None, key: str) -> dict | None:
        if meta is None:
            return None
        data = meta.get(key)
        return data if isinstance(data, dict) else None


class RecordFieldComparator(StrictComparator):
    """按归一化字段逐事件比较."""

    def __init__(self, protocol: str) -> None:
        super().__init__(protocol)
