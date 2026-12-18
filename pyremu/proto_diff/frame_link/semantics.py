# SPDX-LICENSE-IDENTIFIER: MIT
"""协议语义反馈类型、请求应答关联跟踪与语义轨迹."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from pyremu.proto_diff.actions import reverse_direction
from pyremu.proto_diff.event_log import FeedbackRecord, FrameRecord
from pyremu.proto_diff.trace import TraceEvent, TraceNormalizer


class FeedbackKind(StrEnum):
    """请求与应答的语义判定结果."""

    VALID_RESPONSE = "ok_resp"
    INVALID_RESPONSE = "invalid_response"
    UNEXPECTED_RESPONSE = "unexp_resp"
    MISSING_RESPONSE = "miss_resp"


@dataclass(frozen=True, slots=True)
class SemanticFeedback:
    """一次请求应答的语义判定."""

    protocol: str
    kind: FeedbackKind
    direction: str
    rule: str
    request_direction: str | None = None
    request_frame: int | None = None
    response_frame: int | None = None
    fields: tuple[tuple[str, object], ...] = ()
    record_seq: int = 0

    def to_trace_event(self) -> TraceEvent:
        """转换为可比较的语义轨迹事件."""
        values: dict[str, object] = dict(self.fields)
        values["rule"] = self.rule
        values["request_direction"] = self.request_direction or ""
        values["request_frame"] = (
            -1 if self.request_frame is None else self.request_frame
        )
        values["response_frame"] = (
            -1 if self.response_frame is None else self.response_frame
        )
        return TraceEvent(
            direction=self.direction,
            protocol=f"{self.protocol}.semantic",
            kind=self.kind.value,
            fields=tuple(sorted(values.items())),
            record_seq=self.record_seq,
        )

    def to_record(self) -> FeedbackRecord:
        """转换为可写入事件日志的记录."""
        return FeedbackRecord(
            protocol=self.protocol,
            kind=self.kind.value,
            direction=self.direction,
            rule=self.rule,
            request_direction=self.request_direction,
            request_frame=self.request_frame,
            response_frame=self.response_frame,
            fields=dict(self.fields),
            record_seq=self.record_seq,
        )


@dataclass(frozen=True, slots=True)
class PendingRequest:
    """等待反向应答的一条请求."""

    protocol: str
    request_direction: str
    response_direction: str
    request_frame: int
    rule: str
    context: object
    record_seq: int
    deadline_ms: int | None
    timeout_fields: tuple[tuple[str, object], ...] = ()


class ResponseTracker:
    """按方向维护请求与应答的关联状态、移除与超时."""

    def __init__(
        self,
        protocol: str,
        timeout_ms: int | None = None,
    ) -> None:
        if timeout_ms is not None and timeout_ms < 0:
            raise ValueError("超时时间不能为负")
        self._protocol = protocol
        self._timeout_ms = timeout_ms
        self._pending: list[PendingRequest] = []

    def add(
        self,
        record: FrameRecord,
        rule: str,
        context: object,
        timeout_fields: tuple[tuple[str, object], ...] = (),
    ) -> PendingRequest | None:
        """登记一个等待反向应答的请求."""
        response_direction = reverse_direction(record.direction)
        if response_direction is None:
            return None
        for item in self._pending:
            if (
                item.request_direction == record.direction
                and item.rule == rule
                and item.context == context
            ):
                return item
        item = PendingRequest(
            protocol=self._protocol,
            request_direction=record.direction,
            response_direction=response_direction,
            request_frame=record.frame,
            rule=rule,
            context=context,
            record_seq=record.seq,
            deadline_ms=self._deadline(
                record.released_ms or record.received_ms
            ),
            timeout_fields=timeout_fields,
        )
        self._pending.append(item)
        return item

    def responses_to(self, response_direction: str) -> list[PendingRequest]:
        """返回等待该方向应答的请求列表."""
        return [
            item
            for item in self._pending
            if item.response_direction == response_direction
        ]

    def complete(self, item: PendingRequest) -> None:
        """移除已处理的请求."""
        if item in self._pending:
            self._pending.remove(item)

    def pending(self) -> list[PendingRequest]:
        """返回当前全部未完成请求."""
        return list(self._pending)

    def next_deadline_ms(self) -> int | None:
        """返回最早的未完成请求截止时刻; 未启用超时或无请求时为 None."""
        deadlines = [
            item.deadline_ms
            for item in self._pending
            if item.deadline_ms is not None
        ]
        return min(deadlines) if deadlines else None

    def expire(self, now_ms: int) -> tuple[SemanticFeedback, ...]:
        """返回超时请求的缺失应答反馈."""
        if self._timeout_ms is None:
            return ()
        expired = [
            item
            for item in self._pending
            if item.deadline_ms is not None and now_ms >= item.deadline_ms
        ]
        if not expired:
            return ()
        self._pending = [item for item in self._pending if item not in expired]
        return tuple(
            SemanticFeedback(
                protocol=item.protocol,
                kind=FeedbackKind.MISSING_RESPONSE,
                direction=item.request_direction,
                rule=item.rule,
                request_direction=item.request_direction,
                request_frame=item.request_frame,
                fields=item.timeout_fields,
                record_seq=item.record_seq,
            )
            for item in expired
        )

    def _deadline(self, now_ms: int) -> int | None:
        if self._timeout_ms is None:
            return None
        return now_ms + self._timeout_ms


class SemanticModel(ABC):
    """有状态协议的语义模型."""

    protocol: str

    @abstractmethod
    def observe(self, record: FrameRecord) -> tuple[SemanticFeedback, ...]:
        """观察一个帧记录, 返回其触发或满足的语义反馈."""

    @abstractmethod
    def expire(self, now_ms: int) -> tuple[SemanticFeedback, ...]:
        """推进逻辑时钟, 返回超时的未应答请求反馈."""

    def next_deadline_ms(self) -> int | None:
        """返回最近一个待超时请求的截止时刻; 没有待超时请求时返回 None."""
        return None


class CompositeSemanticModel(SemanticModel):
    """组合多个协议语义模型, 按顺序汇总观察与超时反馈."""

    protocol = "composite"

    def __init__(self, models: tuple[SemanticModel, ...]) -> None:
        self._models = models

    def observe(self, record: FrameRecord) -> tuple[SemanticFeedback, ...]:
        feedback: list[SemanticFeedback] = []
        for model in self._models:
            feedback.extend(model.observe(record))
        return tuple(feedback)

    def expire(self, now_ms: int) -> tuple[SemanticFeedback, ...]:
        feedback: list[SemanticFeedback] = []
        for model in self._models:
            feedback.extend(model.expire(now_ms))
        return tuple(feedback)

    def next_deadline_ms(self) -> int | None:
        deadlines: list[int] = []
        for model in self._models:
            deadline = model.next_deadline_ms()
            if deadline is not None:
                deadlines.append(deadline)
        return min(deadlines) if deadlines else None


class SemanticTraceNormalizer(TraceNormalizer):
    """把事件日志转换为语义反馈轨迹."""

    def __init__(
        self,
        model_factory: Callable[[], SemanticModel],
        timeout_ms: int | None = None,
    ) -> None:
        model = model_factory()
        self.protocol = f"{model.protocol}.semantic"
        self._model_factory = model_factory
        self._timeout_ms = timeout_ms

    def normalize(
        self,
        records: tuple[FrameRecord, ...],
    ) -> list[TraceEvent]:
        model = self._model_factory()
        events: list[TraceEvent] = []
        ordered = sorted(
            records,
            key=lambda record: (
                record.released_ms or record.received_ms,
                record.seq,
            ),
        )
        last_ms = 0
        for record in ordered:
            now_ms = record.released_ms or record.received_ms
            last_ms = max(last_ms, now_ms)
            events.extend(
                feedback.to_trace_event() for feedback in model.expire(now_ms)
            )
            events.extend(
                feedback.to_trace_event() for feedback in model.observe(record)
            )
        if self._timeout_ms is not None:
            events.extend(
                feedback.to_trace_event()
                for feedback in model.expire(last_ms + self._timeout_ms)
            )
        return events


__all__ = [
    "CompositeSemanticModel",
    "FeedbackKind",
    "PendingRequest",
    "ResponseTracker",
    "SemanticFeedback",
    "SemanticModel",
    "SemanticTraceNormalizer",
]
