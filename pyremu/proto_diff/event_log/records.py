"""事件日志记录类型与格式异常."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from pyremu.basic_types import StrValues
from pyremu.basic_types.exceptions import LogFormatError
from pyremu.proto_diff.fuzz.outcome import parse_outcome, ParseOutcome
from pyremu.proto_diff.ops import Action, Patch, Patches
from pyremu.utils.cast import cast_int, cast_str


@dataclass(frozen=True, slots=True)
class ReplaySource:
    """重放来源: 同方向、已投递的帧序号."""

    direction: str
    frame: int

    def to_json(self) -> dict:
        return {"direction": self.direction, "frame": self.frame}

    @classmethod
    def from_json(cls, fields: dict) -> ReplaySource:
        direction = cast_str(fields.get("direction"), error_type=LogFormatError)
        return cls(
            direction,
            cast_int(fields.get("frame"), error_type=LogFormatError),
        )


@dataclass(frozen=True, slots=True)
class FrameRecord:
    """一次投递决定."""

    direction: str
    frame: int
    action: str
    input: dict | None = None
    output: dict | None = None
    patches: Patches = ()
    replay: ReplaySource | None = None
    delay_ms: int = 0
    received_ms: int = 0
    released_ms: int = 0
    seq: int = 0

    def to_json(self) -> dict:
        fields: dict[str, Any] = {
            "type": "frame",
            "seq": self.seq,
            "direction": self.direction,
            "frame": self.frame,
            "action": self.action,
            "input": self.input,
            "output": self.output,
            "received_ms": self.received_ms,
            "released_ms": self.released_ms,
        }
        if self.patches:
            fields["patches"] = [patch.to_json() for patch in self.patches]
        if self.replay is not None:
            fields["replay"] = self.replay.to_json()
        if self.delay_ms:
            fields["delay_ms"] = self.delay_ms
        return fields

    @classmethod
    def from_json(cls, fields: dict) -> FrameRecord:
        patches = tuple(
            Patch.from_json(item) for item in fields.get("patches", ())
        )
        replay = fields.get("replay")
        return cls(
            direction=cast_str(
                fields.get("direction"), error_type=LogFormatError
            ),
            frame=cast_int(fields.get("frame"), error_type=LogFormatError),
            action=cast_str(fields.get("action"), error_type=LogFormatError),
            input=fields.get("input"),
            output=fields.get("output"),
            patches=patches,
            replay=(
                ReplaySource.from_json(replay)
                if isinstance(replay, dict)
                else None
            ),
            delay_ms=cast_int(
                fields.get("delay_ms", 0), error_type=LogFormatError
            ),
            received_ms=cast_int(
                fields.get("received_ms", 0), error_type=LogFormatError
            ),
            released_ms=cast_int(
                fields.get("released_ms", 0), error_type=LogFormatError
            ),
            seq=cast_int(fields.get("seq"), error_type=LogFormatError),
        )

    def to_mutation_record(self) -> MutationRecord | None:
        """返回非 pass 动作对应的变异记录."""
        if self.action == Action.PASS:
            return None
        field_paths = tuple(
            sorted({patch.field for patch in self.patches if patch.field})
        )
        operations = tuple(
            sorted({patch.operation or "unknown" for patch in self.patches})
        )
        return MutationRecord(
            direction=self.direction,
            frame_index=self.frame,
            action=Action(self.action),
            field_paths=field_paths,
            operations=operations,
            outcome=parse_outcome(self.output),
        )


FrameRecords = tuple[FrameRecord, ...]


@dataclass(frozen=True, slots=True)
class FeedbackRecord:
    """一次请求应答语义判定记录."""

    protocol: str
    kind: str
    direction: str
    rule: str
    request_direction: str | None = None
    request_frame: int | None = None
    response_frame: int | None = None
    fields: dict = field(default_factory=dict)
    record_seq: int = 0
    seq: int = 0

    def to_json(self) -> dict:
        fields: dict[str, Any] = {
            "type": "feedback",
            "seq": self.seq,
            "protocol": self.protocol,
            "kind": self.kind,
            "direction": self.direction,
            "rule": self.rule,
            "fields": dict(sorted(self.fields.items())),
            "record_seq": self.record_seq,
        }
        if self.request_direction is not None:
            fields["request_direction"] = self.request_direction
        if self.request_frame is not None:
            fields["request_frame"] = self.request_frame
        if self.response_frame is not None:
            fields["response_frame"] = self.response_frame
        return fields

    @classmethod
    def from_json(cls, fields: dict) -> FeedbackRecord:
        return cls(
            protocol=cast_str(
                fields.get("protocol", ""), error_type=LogFormatError
            ),
            kind=cast_str(fields.get("kind", ""), error_type=LogFormatError),
            direction=cast_str(
                fields.get("direction", ""), error_type=LogFormatError
            ),
            rule=cast_str(fields.get("rule", ""), error_type=LogFormatError),
            request_direction=(
                cast_str(
                    fields["request_direction"],
                    error_type=LogFormatError,
                )
                if fields.get("request_direction") is not None
                else None
            ),
            request_frame=(
                cast_int(fields["request_frame"], error_type=LogFormatError)
                if fields.get("request_frame") is not None
                else None
            ),
            response_frame=(
                cast_int(fields["response_frame"], error_type=LogFormatError)
                if fields.get("response_frame") is not None
                else None
            ),
            fields=(
                dict(fields.get("fields", {}))
                if isinstance(fields.get("fields"), dict)
                else {}
            ),
            record_seq=cast_int(
                fields.get("record_seq", 0), error_type=LogFormatError
            ),
            seq=cast_int(fields.get("seq", 0), error_type=LogFormatError),
        )


FeedbackRecords = tuple[FeedbackRecord, ...]


@dataclass(frozen=True, slots=True)
class MutationRecord:
    """broker实施放行以外的动作记录"""

    direction: str
    frame_index: int
    action: Action
    field_paths: StrValues = ()
    operations: StrValues = ()
    outcome: ParseOutcome | None = None

    def to_json(self) -> dict:
        return {
            "direction": self.direction,
            "frame_index": self.frame_index,
            "action": self.action.value,
            "field_paths": list(self.field_paths),
            "operations": list(self.operations),
            "outcome": (
                {
                    "status": self.outcome.status,
                    "field_count": self.outcome.field_count,
                }
                if self.outcome is not None
                else None
            ),
        }


MutationRecords = tuple[MutationRecord, ...]


@dataclass(frozen=True, slots=True)
class EventLog:
    """一份完整日志."""

    header: dict
    frames: FrameRecords
    footer: dict
    feedback: FeedbackRecords = ()

    def mutation_records(self) -> MutationRecords:
        """返回动作不是 pass 的帧记录及其目标字段."""
        return tuple(
            mutation
            for record in self.frames
            if (mutation := record.to_mutation_record()) is not None
        )
