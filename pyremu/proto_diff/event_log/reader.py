"""事件日志读取与格式校验入口."""

from __future__ import annotations

import gzip
import json
from pathlib import Path

from pyremu.basic_types.exceptions import LogFormatError
from pyremu.proto_diff.event_log.records import (
    EventLog,
    FeedbackRecord,
    FrameRecord,
)
from pyremu.proto_diff.event_log.validation import validate_log


def read_log(path: Path) -> EventLog:
    """读取并校验一份事件日志."""
    header: dict | None = None
    footer: dict | None = None
    frames: list[FrameRecord] = []
    feedback: list[FeedbackRecord] = []
    with gzip.open(path, "rt", encoding="utf-8") as stream:
        for line in stream:
            if not line.strip():
                continue
            record = json.loads(line)
            if not isinstance(record, dict):
                raise LogFormatError("每行必须是 JSON 对象")
            kind = record.get("type")
            if kind == "header":
                header = record
            elif kind == "footer":
                footer = record
            elif kind == "frame":
                frames.append(FrameRecord.from_json(record))
            elif kind == "feedback":
                feedback.append(FeedbackRecord.from_json(record))
            else:
                raise LogFormatError(f"未知记录类型: {kind}")
    if header is None or footer is None:
        raise LogFormatError("缺少记录")
    log = EventLog(header, tuple(frames), footer, tuple(feedback))
    validate_log(log)
    return log
