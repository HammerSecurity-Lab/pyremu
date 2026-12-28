"""事件日志: gzip 压缩的 JSON Lines.

每条记录一行 JSON. 头记录登记运行参数, 帧记录登记一次投递决定,
尾记录给出动作计数与未命中事件. 日志只描述注入了什么, 不做判定.
"""

from __future__ import annotations

from pyremu.basic_types.exceptions import LogFormatError
from pyremu.proto_diff.event_log.consts import (
    ACTIONS,
    CAPTURES,
    LOG_VERSION,
    NATURAL_ACTIONS,
)
from pyremu.proto_diff.event_log.reader import read_log
from pyremu.proto_diff.event_log.records import (
    EventLog,
    FeedbackRecord,
    FrameRecord,
    FrameRecords,
    MutationRecord,
    MutationRecords,
    ReplaySource,
)
from pyremu.proto_diff.event_log.validation import validate_log
from pyremu.proto_diff.event_log.writer import EventLogWriter

__all__ = [
    "ACTIONS",
    "CAPTURES",
    "EventLog",
    "EventLogWriter",
    "FeedbackRecord",
    "FrameRecord",
    "FrameRecords",
    "LOG_VERSION",
    "LogFormatError",
    "MutationRecord",
    "MutationRecords",
    "NATURAL_ACTIONS",
    "ReplaySource",
    "read_log",
    "validate_log",
]
