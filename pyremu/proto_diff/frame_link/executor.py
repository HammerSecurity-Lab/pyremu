"""帧级链路的动作执行器.

``FrameLink`` 按动作表或策略处理到达帧, 维护待投递队列与投递统计.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from pyremu.proto_diff.actions import Action, DIRECTION_SEPARATOR
from pyremu.proto_diff.event_log import (
    CAPTURES,
    FrameRecord,
    Patch,
)
from pyremu.proto_diff.frame_link.events import FrameEvent, FrameSchedule
from pyremu.proto_diff.frame_link.patches import apply_patches
from pyremu.proto_diff.frame_link.semantics import (
    SemanticFeedback,
    SemanticModel,
)
from pyremu.proto_diff.packet import FrameParser


@dataclass(frozen=True)
class LinkStats:
    """一次运行中的投递统计."""

    delivered: int
    dropped: int
    in_flight: int


@dataclass(frozen=True, slots=True)
class _FrameContext:
    """一个到达帧在执行器内的处理上下文."""

    direction: str
    frame: int
    destination: str
    now_ms: int
    is_capture: bool
    input_meta: dict


@dataclass(slots=True)
class _Pending:
    due_ms: int
    order: int
    destination: str
    frame: bytes


@dataclass(slots=True)
class _PreparedDelivery:
    """等待乱序批处理的已决定投递."""

    context: _FrameContext
    action: str
    raw_frame: bytes
    delivered: bytes
    output_meta: dict
    patches: tuple[Patch, ...] = ()
    delay_ms: int = 0


@dataclass(slots=True)
class _ReorderBatch:
    """同一方向上的乱序批次."""

    direction: str
    destination: str
    deadline_ms: int
    entries: list[_PreparedDelivery] = field(default_factory=list)


@dataclass(frozen=True)
class FrameLinkConfig:
    """帧级执行器的构造参数."""

    schedule: FrameSchedule
    frame_parser: FrameParser
    names: tuple[str, str] = ("a", "b")
    base_latency_ms: int = 1
    capture: str | None = None
    semantic_model: SemanticModel | None = None
    reorder_window: int = 64


class FrameLink:
    """应用动作表并维护待投递队列的帧级执行器."""

    def __init__(self, config: FrameLinkConfig) -> None:
        names = config.names
        if len(names) != 2 or names[0] == names[1]:
            raise ValueError("需要两个不同的端点名")
        self._names = names
        self._frame_parser = config.frame_parser
        self._directions = {
            f"{names[0]}{DIRECTION_SEPARATOR}{names[1]}",
            f"{names[1]}{DIRECTION_SEPARATOR}{names[0]}",
        }
        unknown = {
            event.direction for event in config.schedule.events.values()
        } - self._directions
        if unknown:
            raise ValueError(f"动作表包含未知方向: {sorted(unknown)}")
        self._schedule = config.schedule
        self._capture = config.capture or config.schedule.capture
        if self._capture not in CAPTURES:
            raise ValueError(f"未知捕获模式: {self._capture}")
        self._base_latency_ms = config.base_latency_ms
        if config.reorder_window <= 0:
            raise ValueError("reorder_window 必须为正整数")
        self._reorder_window = config.reorder_window
        self._semantic = config.semantic_model
        self._feedback: list[SemanticFeedback] = []
        self._counts: dict[str, int] = {}
        self._delivered: dict[tuple[str, int], bytes] = {}
        self._delivered_meta: dict[tuple[str, int], dict] = {}
        self._pending: list[_Pending] = []
        self._reorder_batches: dict[str, _ReorderBatch] = {}
        self._deferred_records: list[FrameRecord] = []
        self._order = 0
        self._delivered_count = 0
        self._dropped_count = 0

    def receive(
        self,
        source: str,
        frame: bytes,
        now_ms: int,
    ) -> tuple[FrameRecord, ...]:
        """处理一个到达帧, 返回需要写入日志的记录."""
        expired = list(self._finalize_expired(now_ms))
        destination = self._other(source)
        direction = f"{source}{DIRECTION_SEPARATOR}{destination}"
        index = self._counts.get(direction, 0) + 1
        self._counts[direction] = index
        event = self._resolve_event(direction, index, frame)
        is_capture = self._should_capture(direction, index, event)
        input_meta = self._frame_parser.parse(
            frame,
            is_include_payload=is_capture,
        )
        context = _FrameContext(
            direction=direction,
            frame=index,
            destination=destination,
            now_ms=now_ms,
            is_capture=is_capture,
            input_meta=input_meta,
        )
        action = "pass"
        if event is not None and event.action is not Action.REPLAY:
            action = event.action.value
        reorder_records, is_handled = self._handle_reorder(
            context, action, event, frame, now_ms
        )
        records = expired + reorder_records
        if is_handled:
            return tuple(records)
        current = self._process_delivery(context, action, event, frame)
        policy = self._schedule.policy
        if policy is not None:
            policy.observe(direction, index, frame, tuple(current))
        self._observe_semantics(current, policy)
        return tuple(records + current)

    def _resolve_event(
        self,
        direction: str,
        index: int,
        frame: bytes,
    ) -> FrameEvent | None:
        event = self._schedule.get(direction, index)
        if event is not None:
            return event
        policy = self._schedule.policy
        if policy is None:
            return None
        decision = policy.event_for(direction, index, frame)
        if decision is None:
            return None
        return FrameEvent(
            direction,
            index,
            Action(decision.action),
            patches=decision.patches,
            replay=decision.replay,
            count=decision.count,
            delay_ms=decision.delay_ms,
        )

    def _handle_reorder(
        self,
        context: _FrameContext,
        action: str,
        event: FrameEvent | None,
        frame: bytes,
        now_ms: int,
    ) -> tuple[list[FrameRecord], bool]:
        direction = context.direction
        is_plain = event is None or event.action in (
            Action.PASS,
            Action.REORDER,
        )
        batch = self._reorder_batches.get(direction)
        if batch is not None and is_plain and action in ("pass", "reorder"):
            entry = self._prepare_entry(context, action, event, frame)
            batch.entries.append(entry)
            records: list[FrameRecord] = []
            if len(batch.entries) >= self._reorder_window:
                del self._reorder_batches[direction]
                records = self._finalize_batch(
                    batch,
                    now_ms + self._base_latency_ms,
                    is_swap=True,
                )
            if event is not None:
                self._schedule.mark_fired(direction, context.frame)
            return records, True
        records = []
        if batch is not None:
            del self._reorder_batches[direction]
            records = self._finalize_batch(
                batch,
                now_ms + self._base_latency_ms,
                is_swap=len(batch.entries) > 1,
            )
        if action == "reorder":
            hold_ms = max(1, event.delay_ms if event is not None else 0)
            deadline = now_ms + self._base_latency_ms + hold_ms
            entry = self._prepare_entry(context, action, event, frame)
            self._reorder_batches[direction] = _ReorderBatch(
                direction,
                context.destination,
                deadline,
                [entry],
            )
            if event is not None:
                self._schedule.mark_fired(direction, context.frame)
            return records, True
        return records, False

    def _process_delivery(
        self,
        context: _FrameContext,
        action: str,
        event: FrameEvent | None,
        frame: bytes,
    ) -> list[FrameRecord]:
        records: list[FrameRecord] = []
        if action == "drop":
            records.append(self._drop_record(context))
        else:
            records.append(self._deliver_record(context, action, event, frame))
        if event is not None and event.action is Action.DUPLICATE:
            records.extend(self._duplicate_records(event, context, frame))
        if event is not None and event.action is Action.REPLAY:
            records.extend(self._replay_records(event, context))
        if event is not None:
            self._schedule.mark_fired(context.direction, context.frame)
        return records

    def _prepare_entry(
        self,
        context: _FrameContext,
        action: str,
        event: FrameEvent | None,
        frame: bytes,
    ) -> _PreparedDelivery:
        return _PreparedDelivery(
            context=context,
            action=action,
            raw_frame=bytes(frame),
            delivered=bytes(frame),
            output_meta=context.input_meta,
            delay_ms=event.delay_ms if event is not None else 0,
        )

    def _finalize_batch(
        self,
        batch: _ReorderBatch,
        release_ms: int,
        *,
        is_swap: bool,
    ) -> list[FrameRecord]:
        entries = batch.entries
        is_single = len(entries) == 1
        records: list[FrameRecord] = []
        for entry in entries:
            action = entry.action
            if is_single and action == "reorder":
                action = "pass"
            record = FrameRecord(
                direction=entry.context.direction,
                frame=entry.context.frame,
                action=action,
                input=entry.context.input_meta,
                output=entry.output_meta,
                patches=entry.patches,
                received_ms=entry.context.now_ms,
                released_ms=release_ms,
            )
            records.append(record)
            key = (entry.context.direction, entry.context.frame)
            self._delivered[key] = entry.delivered
            self._delivered_meta[key] = entry.output_meta
            self._delivered_count += 1
        ordered = (
            list(reversed(entries)) if is_swap and not is_single else entries
        )
        for entry in ordered:
            self._schedule_delivery(
                release_ms,
                entry.context.destination,
                entry.delivered,
            )
        policy = self._schedule.policy
        for entry, record in zip(entries, records):
            if policy is not None:
                policy.observe(
                    entry.context.direction,
                    entry.context.frame,
                    entry.raw_frame,
                    (record,),
                )
        self._observe_semantics(records, policy)
        return records

    def _finalize_expired(self, now_ms: int) -> list[FrameRecord]:
        records: list[FrameRecord] = []
        for direction in list(self._reorder_batches):
            batch = self._reorder_batches[direction]
            if batch.deadline_ms > now_ms:
                continue
            del self._reorder_batches[direction]
            records.extend(
                self._finalize_batch(
                    batch,
                    batch.deadline_ms,
                    is_swap=len(batch.entries) > 1,
                )
            )
        return records

    def _observe_semantics(
        self,
        records: list[FrameRecord],
        policy,
    ) -> None:
        if self._semantic is None:
            return
        for record in records:
            for feedback in self._semantic.observe(record):
                self._feedback.append(feedback)
                if policy is not None:
                    policy.on_feedback(feedback)

    def _drop_record(self, context: _FrameContext) -> FrameRecord:
        self._dropped_count += 1
        return FrameRecord(
            direction=context.direction,
            frame=context.frame,
            action="drop",
            input=context.input_meta,
            output=None,
            received_ms=context.now_ms,
            released_ms=context.now_ms,
        )

    def _deliver_record(
        self,
        context: _FrameContext,
        action: str,
        event: FrameEvent | None,
        frame: bytes,
    ) -> FrameRecord:
        patches: tuple[Patch, ...] = ()
        delay_ms = event.delay_ms if event is not None else 0
        delivered = frame
        if action == "corrupt":
            if event is None:
                raise ValueError("corrupt 事件缺失")
            delivered = apply_patches(frame, event.patches)
            patches = event.patches
        due_ms = context.now_ms + self._base_latency_ms + delay_ms
        if delivered == frame:
            output_meta = context.input_meta
        else:
            output_meta = self._frame_parser.parse(
                delivered,
                is_include_payload=context.is_capture,
            )
        self._schedule_delivery(due_ms, context.destination, delivered)
        key = (context.direction, context.frame)
        self._delivered[key] = delivered
        self._delivered_meta[key] = output_meta
        self._delivered_count += 1
        return FrameRecord(
            direction=context.direction,
            frame=context.frame,
            action=action,
            input=context.input_meta,
            output=output_meta,
            patches=patches,
            delay_ms=delay_ms,
            received_ms=context.now_ms,
            released_ms=due_ms,
        )

    def _duplicate_records(
        self,
        event: FrameEvent,
        context: _FrameContext,
        frame: bytes,
    ) -> list[FrameRecord]:
        output_meta = context.input_meta
        records: list[FrameRecord] = []
        for copy in range(event.count):
            due_ms = context.now_ms + self._base_latency_ms + copy
            records.append(
                FrameRecord(
                    direction=context.direction,
                    frame=context.frame,
                    action="duplicate",
                    input=None,
                    output=output_meta,
                    delay_ms=event.delay_ms,
                    received_ms=context.now_ms,
                    released_ms=due_ms,
                )
            )
            self._schedule_delivery(due_ms, context.destination, frame)
            self._delivered_count += 1
        return records

    def _replay_records(
        self,
        event: FrameEvent,
        context: _FrameContext,
    ) -> list[FrameRecord]:
        if event.replay is None:
            raise ValueError("replay 事件缺少来源")
        if event.replay.direction != context.direction:
            raise ValueError("重放来源必须与动作同方向")
        source = (event.replay.direction, event.replay.frame)
        source_frame = self._delivered.get(source)
        if source_frame is None:
            raise ValueError(f"重放来源不存在或未投递: {source}")
        output_meta = self._delivered_meta.get(source)
        if output_meta is None:
            output_meta = self._frame_parser.parse(
                source_frame,
                is_include_payload=context.is_capture,
            )
        records: list[FrameRecord] = []
        for copy in range(event.count):
            due_ms = context.now_ms + self._base_latency_ms + copy
            records.append(
                FrameRecord(
                    direction=context.direction,
                    frame=context.frame,
                    action="replay",
                    input=None,
                    output=output_meta,
                    replay=event.replay,
                    received_ms=context.now_ms,
                    released_ms=due_ms,
                )
            )
            self._schedule_delivery(
                due_ms,
                context.destination,
                source_frame,
            )
            self._delivered_count += 1
        return records

    def advance(self, now_ms: int) -> list[tuple[str, bytes]]:
        """取出到期的投递."""
        self._deferred_records.extend(self._finalize_expired(now_ms))
        self._expire_semantics(now_ms)
        if not self._pending:
            return []
        due = [item for item in self._pending if item.due_ms <= now_ms]
        if not due:
            return []
        due.sort(key=lambda item: (item.due_ms, item.order))
        self._pending = [item for item in self._pending if item.due_ms > now_ms]
        return [(item.destination, item.frame) for item in due]

    def take_records(self) -> tuple[FrameRecord, ...]:
        """取走延迟结算的帧记录并清空缓冲."""
        records = tuple(self._deferred_records)
        self._deferred_records.clear()
        return records

    def _reorder_deadlines(self) -> list[int]:
        return [batch.deadline_ms for batch in self._reorder_batches.values()]

    def next_due_ms(self) -> int | None:
        """返回最早待投递时刻; 没有待投递帧时返回 None."""
        deadlines = [item.due_ms for item in self._pending]
        deadlines.extend(self._reorder_deadlines())
        return min(deadlines) if deadlines else None

    def next_wake_ms(self) -> int | None:
        """返回最早投递或语义超时时刻; 两类事件均无时为 None."""
        deadlines: list[int] = [item.due_ms for item in self._pending]
        deadlines.extend(self._reorder_deadlines())
        if self._semantic is not None:
            deadline = self._semantic.next_deadline_ms()
            if deadline is not None:
                deadlines.append(deadline)
        return min(deadlines) if deadlines else None

    def view(self) -> LinkStats:
        return LinkStats(
            delivered=self._delivered_count,
            dropped=self._dropped_count,
            in_flight=len(self._pending)
            + sum(
                len(batch.entries) for batch in self._reorder_batches.values()
            ),
        )

    def _expire_semantics(self, now_ms: int) -> None:
        if self._semantic is None:
            return
        policy = self._schedule.policy
        for feedback in self._semantic.expire(now_ms):
            self._feedback.append(feedback)
            if policy is not None:
                policy.on_feedback(feedback)

    def feedback(self) -> tuple[SemanticFeedback, ...]:
        """已收集且尚未取走的语义反馈."""
        return tuple(self._feedback)

    def take_feedback(self) -> tuple[SemanticFeedback, ...]:
        """取走已收集的语义反馈并清空缓冲."""
        feedback = tuple(self._feedback)
        self._feedback.clear()
        return feedback

    def unfired(self) -> tuple[dict, ...]:
        return self._schedule.unfired()

    def _schedule_delivery(
        self,
        due_ms: int,
        destination: str,
        frame: bytes,
    ) -> None:
        self._order += 1
        self._pending.append(
            _Pending(due_ms, self._order, destination, bytes(frame))
        )

    def _should_capture(
        self,
        direction: str,
        index: int,
        event: FrameEvent | None,
    ) -> bool:
        if self._capture == "full":
            return True
        if self._capture == "event":
            return event is not None or (
                (direction, index) in self._schedule.replay_sources
            )
        return False

    def _other(self, source: str) -> str:
        if source == self._names[0]:
            return self._names[1]
        if source == self._names[1]:
            return self._names[0]
        raise ValueError(f"未知端点: {source}")
