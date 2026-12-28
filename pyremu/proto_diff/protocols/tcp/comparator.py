"""TCP 轨迹的语义比较."""

from __future__ import annotations

from collections.abc import Sequence

from pyremu.basic_types import IntPair, StrValues
from pyremu.proto_diff.differential.compare import Mismatch
from pyremu.proto_diff.protocols.tcp.consts import (
    TCP_FLAG_ACK,
    TCP_FLAG_FIN,
    TCP_FLAG_RST,
    TCP_FLAG_SYN,
)
from pyremu.proto_diff.types import Comparator, TraceEvents

Interval = IntPair
Intervals = tuple[Interval, ...]
Ports = tuple[object, object]


class TcpComparator(Comparator):
    protocol = "tcp"

    def compare(
        self,
        direction: str,
        expected: TraceEvents,
        actual: TraceEvents,
    ) -> list[Mismatch]:
        mismatches: list[Mismatch] = []
        mismatches.extend(
            self._compare_value(
                "tcp.control",
                direction,
                self._control_signature(expected),
                self._control_signature(actual),
            )
        )
        mismatches.extend(
            self._compare_value(
                "tcp.data",
                direction,
                self._data_coverage(expected),
                self._data_coverage(actual),
            )
        )
        mismatches.extend(
            self._compare_value(
                "tcp.payload",
                direction,
                self._stream_digest(expected),
                self._stream_digest(actual),
            )
        )
        mismatches.extend(
            self._compare_value(
                "tcp.ack",
                direction,
                self._final_ack(expected),
                self._final_ack(actual),
            )
        )
        mismatches.extend(
            self._compare_value(
                "tcp.ports",
                direction,
                self._ports(expected),
                self._ports(actual),
            )
        )
        return mismatches

    @staticmethod
    def _compare_value(
        rule: str,
        direction: str,
        expected: object,
        actual: object,
    ) -> list[Mismatch]:
        if expected == actual:
            return []
        return [Mismatch(rule, direction, 0, expected, actual)]

    @staticmethod
    def _control_signature(events: TraceEvents) -> StrValues:
        signature = []
        for event in events:
            flags = event.int_field("flags") or 0
            if flags & TCP_FLAG_SYN:
                signature.append("syn-ack" if flags & TCP_FLAG_ACK else "syn")
            if flags & TCP_FLAG_FIN:
                signature.append("fin-ack" if flags & TCP_FLAG_ACK else "fin")
            if flags & TCP_FLAG_RST:
                signature.append("rst")
        return tuple(signature)

    @classmethod
    def _data_coverage(
        cls,
        events: TraceEvents,
    ) -> Intervals:
        intervals = [
            (event.offset, event.offset + event.length)
            for event in events
            if event.offset is not None and event.length is not None
        ]
        return cls._merge_intervals(intervals)

    @staticmethod
    def _merge_intervals(
        intervals: Sequence[Interval],
    ) -> Intervals:
        merged = []
        for start, end in sorted(intervals):
            if merged and start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], end))
            else:
                merged.append((start, end))
        return tuple(merged)

    @staticmethod
    def _stream_digest(events: TraceEvents) -> object | None:
        for event in events:
            value = event.field("stream_sha256")
            if value is not None:
                return value
        return None

    @staticmethod
    def _final_ack(events: TraceEvents) -> int | None:
        """取最后一条携带 ACK 的事件; 相对序号按 32 位取模后不能按数值取最大."""
        for event in reversed(events):
            ack = event.int_field("ack")
            if ack is not None:
                return ack
        return None

    @staticmethod
    def _ports(events: TraceEvents) -> Ports | None:
        if not events:
            return None
        event = events[0]
        return event.field("src_port"), event.field("dst_port")


__all__ = ["TcpComparator"]
