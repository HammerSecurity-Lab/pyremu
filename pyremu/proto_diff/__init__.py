"""网络协议栈的帧模型、事件日志与差分检查.

事件日志由帧级执行器产生; 轨迹归一化与差分比较在事后读取日志, 与
被测实现无关.
"""

from __future__ import annotations

from pyremu.proto_diff.differential.compare import compare, DiffReport, Mismatch
from pyremu.proto_diff.event_log import (
    EventLog,
    EventLogWriter,
    FrameRecord,
    read_log,
)
from pyremu.proto_diff.link import FrameLink, FrameSchedule
from pyremu.proto_diff.ops import (
    Patch,
)
from pyremu.proto_diff.semantics import (
    FeedbackKind,
    SemanticFeedback,
    SemanticTraceNormalizer,
)
from pyremu.proto_diff.types import (
    ProtocolTrace,
)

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
    "ResponseFlow",
    "ResponseFlowReport",
    "ResponseStep",
    "SemanticFeedback",
    "SemanticTraceNormalizer",
    "compare",
    "normalize",
    "read_log",
]
