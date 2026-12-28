# SPDX-LICENSE-IDENTIFIER: MIT
"""Broker 运行期的统计、语义反馈与语料状态."""

from __future__ import annotations

import threading

from pyremu.proto_diff.broker.metrics import BrokerMetrics
from pyremu.proto_diff.event_log import (
    FrameRecord,
    MutationRecord,
    MutationRecords,
)
from pyremu.proto_diff.fuzz.automaton import START_STATE, TraceAutomaton
from pyremu.proto_diff.fuzz.corpus import CoverageSet, CoverageTracker
from pyremu.proto_diff.fuzz.seed_sequence import (
    MAX_SEED_BYTES,
    MAX_SEED_FRAMES,
    SeedFrame,
    SeedFrames,
)
from pyremu.proto_diff.semantics import SemanticFeedback, SemanticFeedbacks


class BrokerState:
    """Broker 运行期的统计、语义反馈与语料状态."""

    def __init__(self) -> None:
        self._statistics = (0, 0, 0)
        self._state_lock = threading.Condition()
        self._queue_state = {
            "pending_incoming": 0,
            "in_flight": 0,
            "queued_bytes": 0,
            "next_wake_ms": None,
            "is_drained": True,
        }
        self._metrics = BrokerMetrics()
        self._semantic_feedback: list[SemanticFeedback] = []
        self._mutations: list[MutationRecord] = []
        self._activity = 0
        self._coverage = CoverageTracker()
        self._trace_automaton = TraceAutomaton()
        self._trace_state = START_STATE
        self._seed_frames: list[SeedFrame] = []
        self._seed_bytes = 0

    def observe_incoming(self, source: str, frame: bytes) -> None:
        self._capture_seed(source, frame)
        self._activity += 1
        self._metrics.add_incoming(source, len(frame))

    def emit_record(self, record: FrameRecord) -> None:
        self._metrics.add_record(record)
        self._coverage.add_record(record)
        mutation = record.to_mutation_record()
        if mutation is not None:
            self._mutations.append(mutation)

    def observe_forwarded(self, size: int) -> None:
        self._activity += 1
        self._metrics.add_forwarded(size)

    def observe_feedback(self, feedback: SemanticFeedback) -> None:
        with self._state_lock:
            self._semantic_feedback.append(feedback)
            self._state_lock.notify_all()
        self._metrics.add_feedback(feedback)
        self._coverage.add_feedback(feedback)
        source = self._trace_state
        transition = self._trace_automaton.extend(
            source,
            feedback.to_trace_event(),
        )
        self._trace_state = transition.destination
        signature = f"{feedback.protocol}:{feedback.kind.value}:{feedback.rule}"
        self._coverage.add_state(signature)
        self._coverage.add_transition(signature)

    def finish(self, delivered: int, dropped: int, in_flight: int) -> None:
        self._statistics = (delivered, dropped, in_flight)

    def update_queue_state(
        self,
        pending_incoming: int,
        in_flight: int,
        queued_bytes: int,
        next_wake_ms: int | None,
    ) -> None:
        state = {
            "pending_incoming": pending_incoming,
            "in_flight": in_flight,
            "queued_bytes": queued_bytes,
            "next_wake_ms": next_wake_ms,
            "is_drained": (
                pending_incoming == 0 and in_flight == 0 and queued_bytes == 0
            ),
        }
        with self._state_lock:
            self._queue_state = state
            self._state_lock.notify_all()

    def pending_state(self) -> dict:
        with self._state_lock:
            return dict(self._queue_state)

    def wait_for_feedback_count(self, count: int, timeout_s: float) -> bool:
        with self._state_lock:
            return self._state_lock.wait_for(
                lambda: len(self._semantic_feedback) >= count,
                timeout_s,
            )

    def wait_for_captured_count(self, count: int, timeout_s: float) -> bool:
        with self._state_lock:
            return self._state_lock.wait_for(
                lambda: len(self._seed_frames) >= count,
                timeout_s,
            )

    def wait_for_in_flight(self, timeout_s: float) -> bool:
        with self._state_lock:
            return self._state_lock.wait_for(
                lambda: self._queue_state["in_flight"] > 0,
                timeout_s,
            )

    def wait_for_drained(self, timeout_s: float) -> bool:
        with self._state_lock:
            return self._state_lock.wait_for(
                lambda: self._queue_state["is_drained"],
                timeout_s,
            )

    def metrics(self) -> dict:
        data = self._metrics.to_json()
        delivered, dropped, in_flight = self._statistics
        data.update(
            {
                "delivered": delivered,
                "dropped": dropped,
                "in_flight": in_flight,
            }
        )
        return data

    def summary(self) -> str:
        delivered, dropped, in_flight = self._statistics
        return (
            f"broker: delivered={delivered} dropped={dropped} "
            f"in_flight={in_flight}"
        )

    def semantic_feedback(self) -> SemanticFeedbacks:
        with self._state_lock:
            return tuple(self._semantic_feedback)

    def activity_count(self) -> int:
        return self._activity

    def coverage_set(self) -> CoverageSet:
        return self._coverage.snapshot()

    def coverage_count(self) -> int:
        return self._coverage.count

    def mutation_records(self) -> MutationRecords:
        return tuple(self._mutations)

    def captured_sequence(self) -> SeedFrames:
        with self._state_lock:
            return tuple(self._seed_frames)

    def _capture_seed(self, source: str, frame: bytes) -> None:
        with self._state_lock:
            if len(self._seed_frames) >= MAX_SEED_FRAMES:
                return
            if self._seed_bytes + len(frame) > MAX_SEED_BYTES:
                return
            self._seed_frames.append(SeedFrame(source, bytes(frame)))
            self._seed_bytes += len(frame)
            self._state_lock.notify_all()
        self._seed_bytes += len(frame)
