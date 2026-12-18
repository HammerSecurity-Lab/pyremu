"""事件日志记录类型与格式异常."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from pyremu.basic_types.exceptions import LogFormatError
from pyremu.utils.cast import cast_hex_bytes, cast_int, cast_str


@dataclass(frozen=True, slots=True)
class Patch:
    """对原始帧的一次字节编辑; 偏移相对原始帧."""

    offset: int
    delete: int = 0
    insert: bytes = b""
    expect: bytes | None = None
    # 生成该编辑的变异操作名; 日志未记录时为空.
    operation: str | None = None

    def to_json(self) -> dict:
        fields: dict[str, Any] = {
            "offset": self.offset,
            "delete": self.delete,
            "insert": self.insert.hex(),
        }
        if self.expect is not None:
            fields["expect"] = self.expect.hex()
        if self.operation is not None:
            fields["operation"] = self.operation
        return fields

    @classmethod
    def from_json(cls, fields: dict) -> Patch:
        operation = fields.get("operation")
        if operation is not None:
            operation = cast_str(operation, error_type=LogFormatError)
        return cls(
            offset=cast_int(fields.get("offset"), error_type=LogFormatError),
            delete=cast_int(fields.get("delete", 0), error_type=LogFormatError),
            insert=cast_hex_bytes(
                fields.get("insert", ""), error_type=LogFormatError
            ),
            expect=(
                cast_hex_bytes(fields["expect"], error_type=LogFormatError)
                if fields.get("expect") is not None
                else None
            ),
            operation=operation,
        )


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
    patches: tuple[Patch, ...] = ()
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


@dataclass(frozen=True, slots=True)
class EventLog:
    """一份完整日志."""

    header: dict
    frames: tuple[FrameRecord, ...]
    footer: dict
    feedback: tuple[FeedbackRecord, ...] = ()
