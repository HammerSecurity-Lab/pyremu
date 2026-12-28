# SPDX-LICENSE-IDENTIFIER: MIT
"""TCP 的请求应答语义模型."""

from __future__ import annotations

from dataclasses import dataclass

from pyremu.basic_types import FieldPairs
from pyremu.proto_diff.event_log import FrameRecord
from pyremu.proto_diff.protocols.tcp.consts import (
    TCP_FLAG_ACK,
    TCP_FLAG_FIN,
    TCP_FLAG_RST,
    TCP_FLAG_SYN,
)
from pyremu.proto_diff.protocols.tcp.parser import tcp_from_meta
from pyremu.proto_diff.semantics import (
    FeedbackKind,
    PendingRequest,
    ResponseTracker,
    SemanticFeedback,
    SemanticFeedbacks,
)
from pyremu.proto_diff.types import (
    SemanticModel,
)
from pyremu.utils.mask import MASK32


@dataclass(frozen=True)
class _TcpExpectation:
    expected_ack: int
    is_syn: bool


class TcpSemanticModel(SemanticModel):
    """跟踪 SYN、数据与 FIN 的应答并判定 ACK 是否符合累计确认语义."""

    protocol = "tcp"

    def __init__(self, timeout_ms: int | None = None) -> None:
        self._tracker = ResponseTracker(self.protocol, timeout_ms)
        self._last_ack: dict[str, int] = {}

    def observe(self, record: FrameRecord) -> SemanticFeedbacks:
        tcp = tcp_from_meta(record.output)
        if tcp is None:
            return ()
        now_ms = record.released_ms or record.received_ms
        feedback = list(self._tracker.expire(now_ms))
        flags = int(tcp.get("flags", 0))
        seq = int(tcp["seq"])
        ack = int(tcp["ack"])
        payload_length = int(tcp.get("payload_length", 0))
        feedback.extend(
            self._match_response(record, flags, seq, ack, payload_length)
        )
        self._register_request(record, flags, seq, tcp)
        return tuple(feedback)

    def expire(self, now_ms: int) -> SemanticFeedbacks:
        return self._tracker.expire(now_ms)

    def next_deadline_ms(self) -> int | None:
        return self._tracker.next_deadline_ms()

    def _match_response(
        self,
        record: FrameRecord,
        flags: int,
        seq: int,
        ack: int,
        payload_length: int,
    ) -> list[SemanticFeedback]:
        if flags & TCP_FLAG_RST:
            return self._handle_reset(record)
        candidates = self._tracker.responses_to(record.direction)
        if not candidates:
            return self._no_candidate_response(
                record, flags, seq, ack, payload_length
            )
        syn_candidates = [
            item for item in candidates if self._expectation(item).is_syn
        ]
        if syn_candidates and flags & TCP_FLAG_SYN and flags & TCP_FLAG_ACK:
            return self._match_syn_response(record, syn_candidates, seq, ack)
        ack_candidates = [
            item for item in candidates if not self._expectation(item).is_syn
        ]
        if not (flags & TCP_FLAG_ACK) or not ack_candidates:
            return []
        return self._match_ack_response(record, ack_candidates, ack)

    def _no_candidate_response(
        self,
        record: FrameRecord,
        flags: int,
        seq: int,
        ack: int,
        payload_length: int,
    ) -> list[SemanticFeedback]:
        if flags & TCP_FLAG_SYN and flags & TCP_FLAG_ACK:
            return [
                SemanticFeedback(
                    protocol=self.protocol,
                    kind=FeedbackKind.UNEXPECTED_RESPONSE,
                    direction=record.direction,
                    rule="tcp.syn-ack",
                    response_frame=record.frame,
                    fields=(("ack", ack), ("seq", seq)),
                    record_seq=record.seq,
                )
            ]
        if (
            payload_length == 0
            and flags & TCP_FLAG_ACK
            and not flags & (TCP_FLAG_SYN | TCP_FLAG_FIN)
            and self._last_ack.get(record.direction) == ack
        ):
            return [self._duplicate_ack(record)]
        return []

    def _match_syn_response(
        self,
        record: FrameRecord,
        candidates: list[PendingRequest],
        seq: int,
        ack: int,
    ) -> list[SemanticFeedback]:
        feedback: list[SemanticFeedback] = []
        for item in candidates:
            expectation = self._expectation(item)
            self._tracker.complete(item)
            if ack != expectation.expected_ack:
                feedback.append(self._invalid(record, item, "tcp.syn", ack))
                continue
            feedback.append(self._valid(record, item, 0))
            self._tracker.add(
                record,
                "tcp.syn-ack",
                _TcpExpectation((seq + 1) & MASK32, False),
                (("expected_ack_kind", "ack"),),
            )
        return feedback

    def _match_ack_response(
        self,
        record: FrameRecord,
        candidates: list[PendingRequest],
        ack: int,
    ) -> list[SemanticFeedback]:
        covered = [
            item
            for item in candidates
            if self._ack_covers(ack, self._expectation(item).expected_ack)
        ]
        if not covered:
            if self._last_ack.get(record.direction) == ack:
                return [self._duplicate_ack(record)]
            item = candidates[0]
            return [self._invalid(record, item, item.rule, ack)]
        exact = any(
            ((ack - self._expectation(item).expected_ack) & MASK32) == 0
            for item in covered
        )
        if len(covered) == len(candidates) and not exact:
            item = covered[-1]
            return [self._invalid(record, item, item.rule, ack)]
        feedback: list[SemanticFeedback] = []
        for item in covered:
            self._tracker.complete(item)
            delta = (ack - self._expectation(item).expected_ack) & MASK32
            feedback.append(self._valid(record, item, delta))
        self._last_ack[record.direction] = ack
        return feedback

    def _handle_reset(self, record: FrameRecord) -> list[SemanticFeedback]:
        pending = self._tracker.pending()
        self._last_ack.clear()
        return (
            [
                SemanticFeedback(
                    protocol=self.protocol,
                    kind=FeedbackKind.UNEXPECTED_RESPONSE,
                    direction=record.direction,
                    rule="tcp.rst",
                    response_frame=record.frame,
                    record_seq=record.seq,
                )
            ]
            if not pending
            else self._finish_invalid(record, pending, "tcp.rst", None)
        )

    def _duplicate_ack(self, record: FrameRecord) -> SemanticFeedback:
        return SemanticFeedback(
            protocol=self.protocol,
            kind=FeedbackKind.UNEXPECTED_RESPONSE,
            direction=record.direction,
            rule="tcp.duplicate-ack",
            record_seq=record.seq,
        )

    def _register_request(
        self,
        record: FrameRecord,
        flags: int,
        seq: int,
        tcp: dict,
    ) -> None:
        if (flags & TCP_FLAG_RST) or (
            flags & TCP_FLAG_SYN and flags & TCP_FLAG_ACK
        ):
            return
        if flags & TCP_FLAG_SYN:
            self._tracker.add(
                record,
                "tcp.syn",
                _TcpExpectation((seq + 1) & MASK32, True),
                (("expected_ack_kind", "syn"),),
            )
            return
        payload = int(tcp.get("payload_length", 0))
        has_fin = bool(flags & TCP_FLAG_FIN)
        if payload <= 0 and not has_fin:
            return
        consumed = payload + (1 if has_fin else 0)
        self._tracker.add(
            record,
            "tcp.fin" if has_fin else "tcp.data",
            _TcpExpectation((seq + consumed) & MASK32, False),
            (("expected_ack_kind", "ack"),),
        )

    def _valid(
        self,
        record: FrameRecord,
        item: PendingRequest,
        delta: int,
    ) -> SemanticFeedback:
        return SemanticFeedback(
            protocol=self.protocol,
            kind=FeedbackKind.VALID_RESPONSE,
            direction=record.direction,
            rule=item.rule,
            request_direction=item.request_direction,
            request_frame=item.request_frame,
            response_frame=record.frame,
            fields=(("ack_delta", self._signed_delta(delta)),),
            record_seq=record.seq,
        )

    def _invalid(
        self,
        record: FrameRecord,
        item: PendingRequest,
        rule: str,
        ack: int,
    ) -> SemanticFeedback:
        expected = self._expectation(item).expected_ack
        return SemanticFeedback(
            protocol=self.protocol,
            kind=FeedbackKind.INVALID_RESPONSE,
            direction=record.direction,
            rule=rule,
            request_direction=item.request_direction,
            request_frame=item.request_frame,
            response_frame=record.frame,
            fields=(
                (
                    "ack_delta",
                    self._signed_delta((ack - expected) & MASK32),
                ),
            ),
            record_seq=record.seq,
        )

    def _finish_invalid(
        self,
        record: FrameRecord,
        candidates: list[PendingRequest],
        rule: str,
        ack: int | None,
    ) -> list[SemanticFeedback]:
        feedback: list[SemanticFeedback] = []
        for item in candidates:
            self._tracker.complete(item)
            if ack is None:
                values: FieldPairs = ()
            else:
                expected = self._expectation(item).expected_ack
                values = (
                    (
                        "ack_delta",
                        self._signed_delta((ack - expected) & MASK32),
                    ),
                )
            feedback.append(
                SemanticFeedback(
                    protocol=self.protocol,
                    kind=FeedbackKind.INVALID_RESPONSE,
                    direction=record.direction,
                    rule=rule,
                    request_direction=item.request_direction,
                    request_frame=item.request_frame,
                    response_frame=record.frame,
                    fields=values,
                    record_seq=record.seq,
                )
            )
        return feedback

    @staticmethod
    def _expectation(item: PendingRequest) -> _TcpExpectation:
        context = item.context
        if not isinstance(context, _TcpExpectation):
            raise TypeError("TCP 请求上下文类型非法")
        return context

    @staticmethod
    def _ack_covers(ack: int, expected: int) -> bool:
        return ((ack - expected) & MASK32) < (1 << 31)

    @staticmethod
    def _signed_delta(value: int) -> int:
        value &= MASK32
        return value - (1 << 32) if value >= (1 << 31) else value


__all__ = ["TcpSemanticModel"]
