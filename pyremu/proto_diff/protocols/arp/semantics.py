# SPDX-LICENSE-IDENTIFIER: MIT
"""ARP 请求与应答的语义模型."""

from __future__ import annotations

from dataclasses import dataclass

from pyremu.basic_types import FieldPairs
from pyremu.proto_diff.event_log import FrameRecord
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


@dataclass(frozen=True)
class _ArpExpectation:
    sender_mac: str
    sender_ip: str
    target_ip: str


class ArpSemanticModel(SemanticModel):
    """跟踪 ARP 请求与应答并校验地址字段."""

    protocol = "arp"

    def __init__(self, timeout_ms: int | None = None) -> None:
        self._tracker = ResponseTracker(self.protocol, timeout_ms)

    def observe(self, record: FrameRecord) -> SemanticFeedbacks:
        arp = self._arp(record.output)
        if arp is None:
            return ()
        now_ms = record.released_ms or record.received_ms
        feedback = list(self._tracker.expire(now_ms))
        feedback.extend(self._match_reply(record, arp))
        self._register_request(record, arp)
        return tuple(feedback)

    def expire(self, now_ms: int) -> SemanticFeedbacks:
        return self._tracker.expire(now_ms)

    def next_deadline_ms(self) -> int | None:
        return self._tracker.next_deadline_ms()

    def _match_reply(
        self,
        record: FrameRecord,
        arp: dict,
    ) -> list[SemanticFeedback]:
        if not arp.get("is_reply"):
            return []
        candidates = self._tracker.responses_to(record.direction)
        if not candidates:
            return [
                SemanticFeedback(
                    protocol=self.protocol,
                    kind=FeedbackKind.UNEXPECTED_RESPONSE,
                    direction=record.direction,
                    rule="arp.resolve",
                    response_frame=record.frame,
                    fields=self._reply_fields(arp),
                    record_seq=record.seq,
                )
            ]
        matched = [
            item
            for item in candidates
            if self._is_valid_reply(self._expectation(item), arp)
        ]
        if not matched:
            item = self._closest_candidate(candidates, arp)
            self._tracker.complete(item)
            return [self._invalid(record, item, arp)]
        feedback: list[SemanticFeedback] = []
        for item in matched:
            self._tracker.complete(item)
            feedback.append(
                SemanticFeedback(
                    protocol=self.protocol,
                    kind=FeedbackKind.VALID_RESPONSE,
                    direction=record.direction,
                    rule="arp.resolve",
                    request_direction=item.request_direction,
                    request_frame=item.request_frame,
                    response_frame=record.frame,
                    fields=self._reply_fields(arp),
                    record_seq=record.seq,
                )
            )
        return feedback

    def _register_request(
        self,
        record: FrameRecord,
        arp: dict,
    ) -> None:
        if not arp.get("is_request"):
            return
        sender_mac = str(arp.get("sender_mac", ""))
        sender_ip = str(arp.get("sender_ip", ""))
        target_ip = str(arp.get("target_ip", ""))
        self._tracker.add(
            record,
            "arp.resolve",
            _ArpExpectation(sender_mac, sender_ip, target_ip),
            (
                ("sender_ip", sender_ip),
                ("target_ip", target_ip),
            ),
        )

    def _invalid(
        self,
        record: FrameRecord,
        item: PendingRequest,
        arp: dict,
    ) -> SemanticFeedback:
        expected = self._expectation(item)
        return SemanticFeedback(
            protocol=self.protocol,
            kind=FeedbackKind.INVALID_RESPONSE,
            direction=record.direction,
            rule="arp.resolve",
            request_direction=item.request_direction,
            request_frame=item.request_frame,
            response_frame=record.frame,
            fields=(
                ("actual_sender_ip", str(arp.get("sender_ip", ""))),
                ("actual_sender_mac", str(arp.get("sender_mac", ""))),
                ("actual_target_ip", str(arp.get("target_ip", ""))),
                ("actual_target_mac", str(arp.get("target_mac", ""))),
                ("expected_sender_ip", expected.sender_ip),
                ("expected_sender_mac", expected.sender_mac),
                ("expected_target_ip", expected.target_ip),
            ),
            record_seq=record.seq,
        )

    @staticmethod
    def _is_valid_reply(
        expected: _ArpExpectation,
        arp: dict,
    ) -> bool:
        return (
            arp.get("sender_ip") == expected.target_ip
            and arp.get("target_ip") == expected.sender_ip
            and arp.get("target_mac") == expected.sender_mac
        )

    @staticmethod
    def _closest_candidate(
        candidates: list[PendingRequest],
        arp: dict,
    ) -> PendingRequest:
        sender_ip = arp.get("sender_ip")
        for item in candidates:
            if ArpSemanticModel._expectation(item).target_ip == sender_ip:
                return item
        return candidates[0]

    @staticmethod
    def _reply_fields(arp: dict) -> FieldPairs:
        return (
            ("sender_ip", str(arp.get("sender_ip", ""))),
            ("sender_mac", str(arp.get("sender_mac", ""))),
            ("target_ip", str(arp.get("target_ip", ""))),
            ("target_mac", str(arp.get("target_mac", ""))),
        )

    @staticmethod
    def _expectation(item: PendingRequest) -> _ArpExpectation:
        context = item.context
        if not isinstance(context, _ArpExpectation):
            raise TypeError("ARP 请求上下文类型非法")
        return context

    @staticmethod
    def _arp(meta: dict | None) -> dict | None:
        if meta is None:
            return None
        arp = meta.get("arp")
        return arp if isinstance(arp, dict) else None


__all__ = ["ArpSemanticModel"]
