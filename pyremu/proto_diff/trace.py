# SPDX-LICENSE-IDENTIFIER: MIT
"""协议轨迹的基础抽象.

本模块只定义事件表示与归一化器基类, 不认识具体协议. 每种协议在
pyremu.proto_diff.protocols 下实现一个子类, 由调用方组合.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass

from pyremu.proto_diff.event_log import EventLog, FrameRecord


@dataclass(frozen=True, slots=True)
class TraceEvent:
    """归一化后的一个协议事件.

    fields 为按名称排序的字段对; offset 与 length 描述数据区间,
    没有数据区间时均为 None. record_seq 用于合并多个归一化器的事件.
    """

    direction: str
    protocol: str
    kind: str
    fields: tuple[tuple[str, object], ...] = ()
    offset: int | None = None
    length: int | None = None
    record_seq: int = 0

    def field(self, name: str) -> object | None:
        for key, value in self.fields:
            if key == name:
                return value
        return None

    def to_json(self) -> dict:
        return {
            "direction": self.direction,
            "protocol": self.protocol,
            "kind": self.kind,
            "fields": {key: value for key, value in self.fields},
            "offset": self.offset,
            "length": self.length,
            "record_seq": self.record_seq,
        }


@dataclass(frozen=True, slots=True)
class ProtocolTrace:
    """一个变体的完整轨迹."""

    variant: str
    directions: dict[str, tuple[TraceEvent, ...]]

    def to_json(self) -> dict:
        return {
            "variant": self.variant,
            "directions": {
                direction: [event.to_json() for event in events]
                for direction, events in self.directions.items()
            },
        }


class TraceNormalizer(ABC):
    """把帧记录序列转换为某种协议的事件序列."""

    protocol: str

    @abstractmethod
    def normalize(
        self,
        records: tuple[FrameRecord, ...],
    ) -> list[TraceEvent]:
        """返回该协议的全部事件; record_seq 用于恢复事件顺序."""


def normalize(
    log: EventLog,
    normalizers: tuple[TraceNormalizer, ...],
) -> ProtocolTrace:
    """用给定的归一化器处理日志, 并按记录序号合并事件."""
    events: list[TraceEvent] = []
    for normalizer in normalizers:
        events.extend(normalizer.normalize(log.frames))
    directions: dict[str, list[TraceEvent]] = {}
    for event in sorted(events, key=lambda item: item.record_seq):
        directions.setdefault(event.direction, []).append(event)
    return ProtocolTrace(
        variant=str(log.header.get("variant", "")),
        directions={
            direction: tuple(items) for direction, items in directions.items()
        },
    )


__all__ = [
    "ProtocolTrace",
    "TraceEvent",
    "TraceNormalizer",
    "normalize",
]
