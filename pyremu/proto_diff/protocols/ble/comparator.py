"""L2CAP 轨迹的语义比较."""

from __future__ import annotations

from pyremu.proto_diff.compare import Comparator, Mismatch
from pyremu.proto_diff.trace import TraceEvent


class L2capComparator(Comparator):
    """比较信令序列与数据 PDU 的通道和长度序列."""

    protocol = "l2cap"

    def compare(
        self,
        direction: str,
        expected: tuple[TraceEvent, ...],
        actual: tuple[TraceEvent, ...],
    ) -> list[Mismatch]:
        mismatches: list[Mismatch] = []
        mismatches.extend(
            _compare_value(
                "l2cap.signaling",
                direction,
                _signaling_signature(expected),
                _signaling_signature(actual),
            )
        )
        mismatches.extend(
            _compare_value(
                "l2cap.data",
                direction,
                _data_signature(expected),
                _data_signature(actual),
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


def _signaling_signature(
    events: tuple[TraceEvent, ...],
) -> tuple[tuple[object, object], ...]:
    return tuple(
        (event.field("code"), event.field("ident"))
        for event in events
        if event.kind == "signaling"
    )


def _data_signature(
    events: tuple[TraceEvent, ...],
) -> tuple[tuple[object, object, object], ...]:
    return tuple(
        (
            event.field("cid"),
            event.length,
            event.field("payload_sha256"),
        )
        for event in events
        if event.kind == "data"
    )
