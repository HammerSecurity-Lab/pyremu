# SPDX-LICENSE-IDENTIFIER: MIT
"""协议轨迹归一化.

本模块把事件日志交给各协议的归一化器并合并结果.
"""

from __future__ import annotations

from pyremu.proto_diff.event_log import EventLog
from pyremu.proto_diff.types import (
    ProtocolTrace,
    TraceEvent,
    TraceNormalizers,
)


def normalize(
    log: EventLog,
    normalizers: TraceNormalizers,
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


__all__ = ["normalize"]
