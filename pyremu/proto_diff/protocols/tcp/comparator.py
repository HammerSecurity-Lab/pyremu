"""TCP 轨迹的语义比较."""

from __future__ import annotations

from pyremu.proto_diff.compare import Comparator, Mismatch
from pyremu.proto_diff.protocols.tcp.constants import (
    TCP_FLAG_ACK,
    TCP_FLAG_FIN,
    TCP_FLAG_RST,
    TCP_FLAG_SYN,
)
from pyremu.proto_diff.trace import TraceEvent


class TcpComparator(Comparator):
    protocol = "tcp"

    def compare(
        self,
        direction: str,
        expected: tuple[TraceEvent, ...],
        actual: tuple[TraceEvent, ...],
    ) -> list[Mismatch]:
        mismatches: list[Mismatch] = []
        mismatches.extend(
            _compare_value(
                "tcp.control",
                direction,
                _control_signature(expected),
                _control_signature(actual),
            )
        )
        mismatches.extend(
            _compare_value(
                "tcp.data",
                direction,
                _data_coverage(expected),
                _data_coverage(actual),
            )
        )
        mismatches.extend(
            _compare_value(
                "tcp.payload",
                direction,
                _stream_digest(expected),
                _stream_digest(actual),
            )
        )
        mismatches.extend(
            _compare_value(
                "tcp.ack",
                direction,
                _final_ack(expected),
                _final_ack(actual),
            )
        )
        mismatches.extend(
            _compare_value(
                "tcp.ports",
                direction,
                _ports(expected),
                _ports(actual),
            )
        )
        return mismatches


def _compare_value(
    rule: str,
    direction: str,
    expected: object,
    actual: object,
) -> list[Mismatch]:
    if expected == actual:
        return []
    return [Mismatch(rule, direction, 0, expected, actual)]


def _control_signature(events: tuple[TraceEvent, ...]) -> tuple[str, ...]:
    signature: list[str] = []
    for event in events:
        flags = _flags(event)
        if flags & TCP_FLAG_SYN:
            signature.append("syn-ack" if flags & TCP_FLAG_ACK else "syn")
        if flags & TCP_FLAG_FIN:
            signature.append("fin-ack" if flags & TCP_FLAG_ACK else "fin")
        if flags & TCP_FLAG_RST:
            signature.append("rst")
    return tuple(signature)


def _data_coverage(
    events: tuple[TraceEvent, ...],
) -> tuple[tuple[int, int], ...]:
    intervals = [
        (event.offset, event.offset + event.length)
        for event in events
        if event.offset is not None and event.length is not None
    ]
    return _merge_intervals(intervals)


def _merge_intervals(
    intervals: list[tuple[int, int]],
) -> tuple[tuple[int, int], ...]:
    merged: list[tuple[int, int]] = []
    for start, end in sorted(intervals):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return tuple(merged)


def _stream_digest(events: tuple[TraceEvent, ...]) -> object | None:
    for event in events:
        value = event.field("stream_sha256")
        if value is not None:
            return value
    return None


def _final_ack(events: tuple[TraceEvent, ...]) -> int | None:
    acks = [
        event.field("ack")
        for event in events
        if isinstance(event.field("ack"), int)
    ]
    return max(acks) if acks else None


def _ports(events: tuple[TraceEvent, ...]) -> tuple[object, object] | None:
    if not events:
        return None
    return events[0].field("src_port"), events[0].field("dst_port")


def _flags(event: TraceEvent) -> int:
    value = event.field("flags")
    return value if isinstance(value, int) else 0
