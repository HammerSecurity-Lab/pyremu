"""网络协议栈的帧模型、事件日志与差分检查.

事件日志由帧级执行器产生; 轨迹归一化与差分比较在事后读取日志, 与
被测实现无关.
"""

from __future__ import annotations

from pyremu.proto_diff.compare import compare, DiffReport, Mismatch
from pyremu.proto_diff.event_log import (
    EventLog,
    EventLogWriter,
    FrameRecord,
    Patch,
    read_log,
)
from pyremu.proto_diff.frame_link import FrameLink, FrameSchedule
from pyremu.proto_diff.frame_link.semantics import (
    FeedbackKind,
    SemanticFeedback,
    SemanticTraceNormalizer,
)
from pyremu.proto_diff.trace import normalize, ProtocolTrace

__all__ = [
    "DiffReport",
    "EventLog",
    "EventLogWriter",
    "FeedbackKind",
    "FrameLink",
    "FrameRecord",
    "FrameSchedule",
    "Mismatch",
    "Patch",
    "ProtocolTrace",
    "SemanticFeedback",
    "SemanticTraceNormalizer",
    "compare",
    "normalize",
    "read_log",
]
