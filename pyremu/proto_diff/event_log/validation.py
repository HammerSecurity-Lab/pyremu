"""事件日志结构与动作一致性校验."""

from __future__ import annotations

from collections import Counter

from pyremu.basic_types.exceptions import LogFormatError
from pyremu.proto_diff.event_log.consts import ACTIONS, LOG_VERSION
from pyremu.proto_diff.event_log.records import (
    EventLog,
    FrameRecords,
)
from pyremu.proto_diff.ops import Action
from pyremu.proto_diff.types import FrameKey


def validate_log(log: EventLog) -> None:
    """检查序号、帧序号、动作与重放来源."""
    if log.header.get("v") != LOG_VERSION:
        raise LogFormatError("不支持的日志版本")
    _validate_sequence(log.frames)
    _validate_natural_frames(log.frames)
    _validate_replay(log.frames)
    _validate_feedback(log.feedback)
    _validate_footer(log)


def _validate_sequence(frames: FrameRecords) -> None:
    for index, record in enumerate(frames, 1):
        if record.seq != index:
            raise LogFormatError(f"序号不连续: 期望 {index}, 实际 {record.seq}")
        if record.action not in ACTIONS:
            raise LogFormatError(f"未知动作: {record.action}")


def _validate_natural_frames(frames: FrameRecords) -> None:
    counts: dict[str, int] = {}
    for record in frames:
        if record.action == Action.REPLAY.value:
            continue
        current = counts.get(record.direction, 0)
        if record.action == Action.DUPLICATE.value and record.frame == current:
            continue
        expected = current + 1
        if record.frame != expected:
            raise LogFormatError(
                f"{record.direction} 帧序号不连续: "
                f"期望 {expected}, 实际 {record.frame}"
            )
        counts[record.direction] = expected


def _validate_replay(frames: FrameRecords) -> None:
    delivered: dict[FrameKey, bool] = {}
    for record in frames:
        if record.action == "replay":
            if record.replay is None:
                raise LogFormatError("replay 记录缺少来源")
            if record.replay.direction != record.direction:
                raise LogFormatError("重放来源必须与动作同方向")
            source = (record.replay.direction, record.replay.frame)
            if not delivered.get(source, False):
                raise LogFormatError(f"重放来源不存在或未投递: {source}")
            continue
        if record.replay is not None:
            raise LogFormatError("只有 replay 记录可以带来源")
        delivered[(record.direction, record.frame)] = record.output is not None


def _validate_feedback(feedback) -> None:
    for index, record in enumerate(feedback, 1):
        if record.seq != index:
            raise LogFormatError(
                f"反馈序号不连续: 期望 {index}, 实际 {record.seq}"
            )


def _validate_footer(log: EventLog) -> None:
    footer = log.footer
    if footer.get("records") != len(log.frames):
        raise LogFormatError("尾记录的帧数不符")
    counts = Counter(record.action for record in log.frames)
    if footer.get("actions") != dict(sorted(counts.items())):
        raise LogFormatError("尾记录的动作计数不符")
    if footer.get("feedback", len(log.feedback)) != len(log.feedback):
        raise LogFormatError("尾记录的反馈数量不符")
