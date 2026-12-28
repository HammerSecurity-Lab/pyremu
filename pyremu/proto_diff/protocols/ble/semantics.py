# SPDX-LICENSE-IDENTIFIER: MIT
"""L2CAP 信令请求与应答的语义模型."""

from __future__ import annotations

from dataclasses import dataclass

from pyremu.proto_diff.event_log import FrameRecord
from pyremu.proto_diff.protocols.ble.consts import (
    L2CAP_SIGNAL_COMMAND_REJECT,
    L2CAP_SIGNALING_CID,
    L2CAP_SIGNALING_RESPONSES,
)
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

_RULE = "l2cap.signaling"
_REPLY_CODES = frozenset(
    (*L2CAP_SIGNALING_RESPONSES.values(), L2CAP_SIGNAL_COMMAND_REJECT)
)


@dataclass(frozen=True)
class _L2capExpectation:
    ident: int
    expected_code: int


class L2capSemanticModel(SemanticModel):
    """按信令标识跟踪 L2CAP 请求与应答并校验应答命令码."""

    protocol = "l2cap"

    def __init__(self, timeout_ms: int | None = None) -> None:
        self._tracker = ResponseTracker(self.protocol, timeout_ms)

    def observe(self, record: FrameRecord) -> SemanticFeedbacks:
        signaling = self._signaling(record.output)
        if signaling is None:
            return ()
        now_ms = record.released_ms or record.received_ms
        feedback = list(self._tracker.expire(now_ms))
        code = int(signaling.get("code", 0))
        ident = int(signaling.get("ident", 0))
        feedback.extend(self._match_response(record, code, ident))
        self._register_request(record, code, ident)
        return tuple(feedback)

    def expire(self, now_ms: int) -> SemanticFeedbacks:
        return self._tracker.expire(now_ms)

    def next_deadline_ms(self) -> int | None:
        return self._tracker.next_deadline_ms()

    def _match_response(
        self,
        record: FrameRecord,
        code: int,
        ident: int,
    ) -> list[SemanticFeedback]:
        if code not in _REPLY_CODES:
            return []
        candidates = self._tracker.responses_to(record.direction)
        by_ident = [
            item
            for item in candidates
            if self._expectation(item).ident == ident
        ]
        if not by_ident:
            return [
                SemanticFeedback(
                    protocol=self.protocol,
                    kind=FeedbackKind.UNEXPECTED_RESPONSE,
                    direction=record.direction,
                    rule=_RULE,
                    response_frame=record.frame,
                    fields=(("code", code), ("ident", ident)),
                    record_seq=record.seq,
                )
            ]
        matched = [
            item
            for item in by_ident
            if self._accepts_response(self._expectation(item), code)
        ]
        if not matched:
            item = by_ident[0]
            self._tracker.complete(item)
            expected = self._expectation(item).expected_code
            return [
                SemanticFeedback(
                    protocol=self.protocol,
                    kind=FeedbackKind.INVALID_RESPONSE,
                    direction=record.direction,
                    rule=_RULE,
                    request_direction=item.request_direction,
                    request_frame=item.request_frame,
                    response_frame=record.frame,
                    fields=(
                        ("actual_code", code),
                        ("expected_code", expected),
                        ("ident", ident),
                    ),
                    record_seq=record.seq,
                )
            ]
        feedback: list[SemanticFeedback] = []
        for item in matched:
            self._tracker.complete(item)
            expected = self._expectation(item).expected_code
            feedback.append(
                SemanticFeedback(
                    protocol=self.protocol,
                    kind=FeedbackKind.VALID_RESPONSE,
                    direction=record.direction,
                    rule=_RULE,
                    request_direction=item.request_direction,
                    request_frame=item.request_frame,
                    response_frame=record.frame,
                    fields=(
                        ("code", code),
                        ("expected_code", expected),
                        ("ident", ident),
                    ),
                    record_seq=record.seq,
                )
            )
        return feedback

    def _register_request(
        self,
        record: FrameRecord,
        code: int,
        ident: int,
    ) -> None:
        expected = L2CAP_SIGNALING_RESPONSES.get(code)
        if expected is None:
            return
        self._tracker.add(
            record,
            _RULE,
            _L2capExpectation(ident, expected),
            (("code", code), ("ident", ident)),
        )

    @staticmethod
    def _accepts_response(
        expectation: _L2capExpectation,
        code: int,
    ) -> bool:
        return code in (
            expectation.expected_code,
            L2CAP_SIGNAL_COMMAND_REJECT,
        )

    @staticmethod
    def _signaling(meta: dict | None) -> dict | None:
        if meta is None:
            return None
        l2cap = meta.get("l2cap")
        if not isinstance(l2cap, dict):
            return None
        if l2cap.get("cid") != L2CAP_SIGNALING_CID:
            return None
        signaling = l2cap.get("signaling")
        return signaling if isinstance(signaling, dict) else None

    @staticmethod
    def _expectation(item: PendingRequest) -> _L2capExpectation:
        context = item.context
        if not isinstance(context, _L2capExpectation):
            raise TypeError("L2CAP 请求上下文类型非法")
        return context


__all__ = ["L2capSemanticModel"]
