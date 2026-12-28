# SPDX-LICENSE-IDENTIFIER: MIT
"""ICMP 回显请求与应答的语义模型."""

from __future__ import annotations

from dataclasses import dataclass

from pyremu.basic_types import FieldPairs
from pyremu.proto_diff.event_log import FrameRecord
from pyremu.proto_diff.protocols.icmp.consts import (
    ICMP_ECHO_REPLY,
    ICMP_ECHO_REQUEST,
    ICMP_ERROR_TYPES,
    ICMPV6_ECHO_REPLY,
    ICMPV6_ECHO_REQUEST,
    ICMPV6_ERROR_TYPES,
    ICMPV6_NEIGHBOR_ADVERT,
    ICMPV6_NEIGHBOR_SOLICIT,
    ICMPV6_ROUTER_ADVERT,
    ICMPV6_ROUTER_SOLICIT,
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

_UNSPECIFIED_IPV6 = "0000:0000:0000:0000:0000:0000:0000:0000"
_ECHO_RULE = "icmpv6.echo"
_ERROR_RULE = "icmpv6.error"
_NEIGHBOR_RULE = "icmpv6.neighbor"
_ROUTER_RULE = "icmpv6.router"


@dataclass(frozen=True)
class _EchoExpectation:
    ident: int
    seq: int
    payload_length: int


def _echo_fields(icmp: dict) -> FieldPairs:
    return (
        ("code", int(icmp.get("code", 0))),
        ("ident", int(icmp.get("ident", 0))),
        ("payload_length", int(icmp.get("payload_length", 0))),
        ("seq", int(icmp.get("seq", 0))),
    )


def _unexpected(
    protocol: str,
    rule: str,
    record: FrameRecord,
    fields: FieldPairs,
) -> list[SemanticFeedback]:
    return [
        SemanticFeedback(
            protocol=protocol,
            kind=FeedbackKind.UNEXPECTED_RESPONSE,
            direction=record.direction,
            rule=rule,
            response_frame=record.frame,
            fields=fields,
            record_seq=record.seq,
        )
    ]


class IcmpSemanticModel(SemanticModel):
    """跟踪 ICMP 回显请求与应答并校验标识、序号和负载长度."""

    protocol = "icmp"

    def __init__(self, timeout_ms: int | None = None) -> None:
        self._tracker = ResponseTracker(self.protocol, timeout_ms)

    def observe(self, record: FrameRecord) -> SemanticFeedbacks:
        icmp = self._icmp(record.output)
        if icmp is None:
            return ()
        now_ms = record.released_ms or record.received_ms
        feedback = list(self._tracker.expire(now_ms))
        if int(icmp.get("type", 0)) in ICMP_ERROR_TYPES:
            feedback.extend(self._match_error(record, icmp))
        else:
            feedback.extend(self._match_reply(record, icmp))
        self._register_request(record, icmp)
        return tuple(feedback)

    def expire(self, now_ms: int) -> SemanticFeedbacks:
        return self._tracker.expire(now_ms)

    def next_deadline_ms(self) -> int | None:
        return self._tracker.next_deadline_ms()

    def _match_reply(
        self,
        record: FrameRecord,
        icmp: dict,
    ) -> list[SemanticFeedback]:
        if int(icmp.get("type", 0)) != ICMP_ECHO_REPLY:
            return []
        candidates = self._tracker.responses_to(record.direction)
        if not candidates:
            return _unexpected(
                self.protocol,
                "icmp.echo",
                record,
                _echo_fields(icmp),
            )
        reply_ident = int(icmp.get("ident", 0))
        reply_seq = int(icmp.get("seq", 0))
        reply_length = int(icmp.get("payload_length", 0))
        matched = [
            item
            for item in candidates
            if self._expectation(item).ident == reply_ident
            and self._expectation(item).seq == reply_seq
            and self._expectation(item).payload_length == reply_length
            and int(icmp.get("code", 0)) == 0
        ]
        if not matched:
            item = candidates[0]
            self._tracker.complete(item)
            return [self._invalid(record, item, icmp)]
        return [
            self._valid_response(
                record,
                item,
                reply_ident,
                reply_seq,
                reply_length,
            )
            for item in matched
        ]

    def _match_error(
        self,
        record: FrameRecord,
        icmp: dict,
    ) -> list[SemanticFeedback]:
        quoted = icmp.get("quoted")
        if not isinstance(quoted, dict):
            return []
        if (
            int(quoted.get("type", 0)) != ICMP_ECHO_REQUEST
            or int(quoted.get("code", 0)) != 0
        ):
            return []
        ident = int(quoted.get("ident", 0))
        seq = int(quoted.get("seq", 0))
        fields = (
            ("code", int(icmp.get("code", 0))),
            ("ident", ident),
            ("seq", seq),
            ("type", int(icmp.get("type", 0))),
        )
        candidates = [
            item
            for item in self._tracker.responses_to(record.direction)
            if item.rule == "icmp.echo"
        ]
        if not candidates:
            return _unexpected(
                self.protocol,
                "icmp.error",
                record,
                fields,
            )
        matched = [
            item
            for item in candidates
            if self._expectation(item).ident == ident
            and self._expectation(item).seq == seq
        ]
        if not matched:
            item = candidates[0]
            expected = self._expectation(item)
            mismatch_fields = (
                ("actual_code", int(icmp.get("code", 0))),
                ("actual_ident", ident),
                ("actual_seq", seq),
                ("actual_type", int(icmp.get("type", 0))),
                ("expected_ident", expected.ident),
                ("expected_seq", expected.seq),
            )
            return [self._invalid(record, item, "icmp.error", mismatch_fields)]
        return [self._error_response(record, item, fields) for item in matched]

    def _error_response(
        self,
        record: FrameRecord,
        item: PendingRequest,
        fields: FieldPairs,
    ) -> SemanticFeedback:
        self._tracker.complete(item)
        return SemanticFeedback(
            protocol=self.protocol,
            kind=FeedbackKind.VALID_RESPONSE,
            direction=record.direction,
            rule="icmp.error",
            request_direction=item.request_direction,
            request_frame=item.request_frame,
            response_frame=record.frame,
            fields=fields,
            record_seq=record.seq,
        )

    def _valid_response(
        self,
        record: FrameRecord,
        item: PendingRequest,
        ident: int,
        seq: int,
        payload_length: int,
    ) -> SemanticFeedback:
        self._tracker.complete(item)
        return SemanticFeedback(
            protocol=self.protocol,
            kind=FeedbackKind.VALID_RESPONSE,
            direction=record.direction,
            rule="icmp.echo",
            request_direction=item.request_direction,
            request_frame=item.request_frame,
            response_frame=record.frame,
            fields=(
                ("ident", ident),
                ("payload_length", payload_length),
                ("seq", seq),
            ),
            record_seq=record.seq,
        )

    def _register_request(
        self,
        record: FrameRecord,
        icmp: dict,
    ) -> None:
        if int(icmp.get("type", 0)) != ICMP_ECHO_REQUEST:
            return
        if int(icmp.get("code", 0)) != 0:
            return
        ident = int(icmp.get("ident", 0))
        seq = int(icmp.get("seq", 0))
        payload_length = int(icmp.get("payload_length", 0))
        self._tracker.add(
            record,
            "icmp.echo",
            _EchoExpectation(ident, seq, payload_length),
            (("ident", ident), ("seq", seq)),
        )

    def _invalid(
        self,
        record: FrameRecord,
        item: PendingRequest,
        icmp: dict,
    ) -> SemanticFeedback:
        expected = self._expectation(item)
        return SemanticFeedback(
            protocol=self.protocol,
            kind=FeedbackKind.INVALID_RESPONSE,
            direction=record.direction,
            rule="icmp.echo",
            request_direction=item.request_direction,
            request_frame=item.request_frame,
            response_frame=record.frame,
            fields=(
                ("actual_ident", int(icmp.get("ident", 0))),
                ("actual_payload_length", int(icmp.get("payload_length", 0))),
                ("actual_seq", int(icmp.get("seq", 0))),
                ("expected_ident", expected.ident),
                ("expected_payload_length", expected.payload_length),
                ("expected_seq", expected.seq),
            ),
            record_seq=record.seq,
        )

    @staticmethod
    def _expectation(item: PendingRequest) -> _EchoExpectation:
        context = item.context
        if not isinstance(context, _EchoExpectation):
            raise TypeError("ICMP 请求上下文类型非法")
        return context

    @staticmethod
    def _icmp(meta: dict | None) -> dict | None:
        if meta is None:
            return None
        transport = meta.get("transport")
        if not isinstance(transport, dict):
            return None
        icmp = transport.get("icmp")
        return icmp if isinstance(icmp, dict) else None


@dataclass(frozen=True)
class _Icmpv6EchoExpectation:
    ident: int
    seq: int
    payload_length: int


@dataclass(frozen=True)
class _NeighborExpectation:
    target: str


class Icmpv6SemanticModel(SemanticModel):
    """跟踪 ICMPv6 回显与邻居发现的请求应答关联."""

    protocol = "icmpv6"

    def __init__(self, timeout_ms: int | None = None) -> None:
        self._tracker = ResponseTracker(self.protocol, timeout_ms)

    def observe(self, record: FrameRecord) -> SemanticFeedbacks:
        icmpv6 = self._icmpv6(record.output)
        if icmpv6 is None:
            return ()
        now_ms = record.released_ms or record.received_ms
        feedback = list(self._tracker.expire(now_ms))
        icmp_type = int(icmpv6.get("type", 0))
        if icmp_type in ICMPV6_ERROR_TYPES:
            feedback.extend(self._match_error(record, icmpv6))
        elif icmp_type == ICMPV6_ECHO_REPLY:
            feedback.extend(self._match_echo(record, icmpv6))
        elif icmp_type == ICMPV6_NEIGHBOR_ADVERT:
            feedback.extend(self._match_neighbor(record, icmpv6))
        elif icmp_type == ICMPV6_ROUTER_ADVERT:
            feedback.extend(self._match_router(record))
        self._register_request(record, icmpv6)
        return tuple(feedback)

    def expire(self, now_ms: int) -> SemanticFeedbacks:
        return self._tracker.expire(now_ms)

    def next_deadline_ms(self) -> int | None:
        return self._tracker.next_deadline_ms()

    def _match_echo(
        self,
        record: FrameRecord,
        icmpv6: dict,
    ) -> list[SemanticFeedback]:
        candidates = self._candidates(record.direction, _ECHO_RULE)
        if not candidates:
            return _unexpected(
                self.protocol,
                _ECHO_RULE,
                record,
                _echo_fields(icmpv6),
            )
        ident = int(icmpv6.get("ident", 0))
        seq = int(icmpv6.get("seq", 0))
        length = int(icmpv6.get("payload_length", 0))
        matched = [
            item
            for item in candidates
            if int(icmpv6.get("code", 0)) == 0
            and self._echo_expectation(item).ident == ident
            and self._echo_expectation(item).seq == seq
            and self._echo_expectation(item).payload_length == length
        ]
        if matched:
            fields = (
                ("ident", ident),
                ("payload_length", length),
                ("seq", seq),
            )
            return self._complete_valid(record, matched, _ECHO_RULE, fields)
        item = candidates[0]
        expected = self._echo_expectation(item)
        expected_fields = (
            ("actual_ident", ident),
            ("actual_payload_length", length),
            ("actual_seq", seq),
            ("expected_ident", expected.ident),
            ("expected_payload_length", expected.payload_length),
            ("expected_seq", expected.seq),
        )
        return [self._invalid(record, item, _ECHO_RULE, expected_fields)]

    def _match_error(
        self,
        record: FrameRecord,
        icmpv6: dict,
    ) -> list[SemanticFeedback]:
        quoted = icmpv6.get("quoted")
        if not isinstance(quoted, dict):
            return []
        if (
            int(quoted.get("type", 0)) != ICMPV6_ECHO_REQUEST
            or int(quoted.get("code", 0)) != 0
        ):
            return []
        ident = int(quoted.get("ident", 0))
        seq = int(quoted.get("seq", 0))
        fields = (
            ("code", int(icmpv6.get("code", 0))),
            ("ident", ident),
            ("seq", seq),
            ("type", int(icmpv6.get("type", 0))),
        )
        candidates = self._candidates(record.direction, _ECHO_RULE)
        if not candidates:
            return _unexpected(
                self.protocol,
                _ERROR_RULE,
                record,
                fields,
            )
        matched = [
            item
            for item in candidates
            if self._echo_expectation(item).ident == ident
            and self._echo_expectation(item).seq == seq
        ]
        if matched:
            return self._complete_valid(
                record,
                matched,
                _ERROR_RULE,
                fields,
            )
        item = candidates[0]
        expected = self._echo_expectation(item)
        expected_fields = (
            ("actual_code", int(icmpv6.get("code", 0))),
            ("actual_ident", ident),
            ("actual_seq", seq),
            ("actual_type", int(icmpv6.get("type", 0))),
            ("expected_ident", expected.ident),
            ("expected_seq", expected.seq),
        )
        return [self._invalid(record, item, _ERROR_RULE, expected_fields)]

    def _match_neighbor(
        self,
        record: FrameRecord,
        icmpv6: dict,
    ) -> list[SemanticFeedback]:
        candidates = self._candidates(record.direction, _NEIGHBOR_RULE)
        target = str(icmpv6.get("target", ""))
        if not candidates:
            return _unexpected(
                self.protocol,
                _NEIGHBOR_RULE,
                record,
                (("target", target),),
            )
        matched = [
            item
            for item in candidates
            if self._neighbor_expectation(item).target == target
        ]
        if matched:
            fields = (("target", target),)
            return self._complete_valid(record, matched, _NEIGHBOR_RULE, fields)
        item = candidates[0]
        expected = self._neighbor_expectation(item)
        expected_fields = (
            ("actual_target", target),
            ("expected_target", expected.target),
        )
        return [self._invalid(record, item, _NEIGHBOR_RULE, expected_fields)]

    def _match_router(
        self,
        record: FrameRecord,
    ) -> list[SemanticFeedback]:
        candidates = self._candidates(
            record.direction,
            _ROUTER_RULE,
        )
        if not candidates:
            return []
        return self._complete_valid(
            record,
            candidates[:1],
            _ROUTER_RULE,
            (),
        )

    def _complete_valid(
        self,
        record: FrameRecord,
        items: list[PendingRequest],
        rule: str,
        fields: FieldPairs,
    ) -> list[SemanticFeedback]:
        return [self._valid(record, item, rule, fields) for item in items]

    def _valid(
        self,
        record: FrameRecord,
        item: PendingRequest,
        rule: str,
        fields: FieldPairs,
    ) -> SemanticFeedback:
        self._tracker.complete(item)
        return SemanticFeedback(
            protocol=self.protocol,
            kind=FeedbackKind.VALID_RESPONSE,
            direction=record.direction,
            rule=rule,
            request_direction=item.request_direction,
            request_frame=item.request_frame,
            response_frame=record.frame,
            fields=fields,
            record_seq=record.seq,
        )

    def _invalid(
        self,
        record: FrameRecord,
        item: PendingRequest,
        rule: str,
        fields: FieldPairs,
    ) -> SemanticFeedback:
        self._tracker.complete(item)
        return SemanticFeedback(
            protocol=self.protocol,
            kind=FeedbackKind.INVALID_RESPONSE,
            direction=record.direction,
            rule=rule,
            request_direction=item.request_direction,
            request_frame=item.request_frame,
            response_frame=record.frame,
            fields=fields,
            record_seq=record.seq,
        )

    def _register_request(
        self,
        record: FrameRecord,
        icmpv6: dict,
    ) -> None:
        icmp_type = int(icmpv6.get("type", 0))
        if icmp_type == ICMPV6_ECHO_REQUEST and int(icmpv6.get("code", 0)) == 0:
            ident = int(icmpv6.get("ident", 0))
            seq = int(icmpv6.get("seq", 0))
            length = int(icmpv6.get("payload_length", 0))
            self._tracker.add(
                record,
                _ECHO_RULE,
                _Icmpv6EchoExpectation(ident, seq, length),
                (("ident", ident), ("seq", seq)),
            )
            return
        if icmp_type == ICMPV6_NEIGHBOR_SOLICIT:
            if self._ipv6_src(record.output) == _UNSPECIFIED_IPV6:
                return
            target = str(icmpv6.get("target", ""))
            if not target:
                return
            self._tracker.add(
                record,
                _NEIGHBOR_RULE,
                _NeighborExpectation(target),
                (("target", target),),
            )
            return
        if icmp_type == ICMPV6_ROUTER_SOLICIT:
            self._tracker.add(record, _ROUTER_RULE, None)

    def _candidates(
        self,
        direction: str,
        rule: str,
    ) -> list[PendingRequest]:
        return [
            item
            for item in self._tracker.responses_to(direction)
            if item.rule == rule
        ]

    @staticmethod
    def _echo_expectation(item: PendingRequest) -> _Icmpv6EchoExpectation:
        context = item.context
        if not isinstance(context, _Icmpv6EchoExpectation):
            raise TypeError("ICMPv6 回显请求上下文类型非法")
        return context

    @staticmethod
    def _neighbor_expectation(item: PendingRequest) -> _NeighborExpectation:
        context = item.context
        if not isinstance(context, _NeighborExpectation):
            raise TypeError("ICMPv6 邻居请求上下文类型非法")
        return context

    @staticmethod
    def _icmpv6(meta: dict | None) -> dict | None:
        if meta is None:
            return None
        transport = meta.get("transport")
        if not isinstance(transport, dict):
            return None
        icmpv6 = transport.get("icmpv6")
        return icmpv6 if isinstance(icmpv6, dict) else None

    @staticmethod
    def _ipv6_src(meta: dict | None) -> str | None:
        if meta is None:
            return None
        ip = meta.get("ip")
        if not isinstance(ip, dict):
            return None
        v6 = ip.get("v6")
        if not isinstance(v6, dict):
            return None
        src = v6.get("src")
        return src if isinstance(src, str) else None


__all__ = ["IcmpSemanticModel"]
