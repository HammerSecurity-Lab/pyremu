# SPDX-LICENSE-IDENTIFIER: MIT
"""协议轨迹比较的基类与严格比较.

具体协议的语义比较由 ``pyremu.proto_diff.protocols`` 下的子类承担; 未登记
协议的比较退化为逐事件比较.
"""

from __future__ import annotations

from pyremu.basic_types import StrValues
from pyremu.proto_diff.differential.trace import normalize
from pyremu.proto_diff.event_log import EventLog
from pyremu.proto_diff.types import (
    Comparator,
    ProtocolTrace,
    TraceEvent,
    TraceEvents,
    TraceNormalizers,
)
from pyremu.utils.compare import (
    ComparisonResult,
    Mismatch,
    strict_compare,
)


class DiffReport(ComparisonResult):
    """协议轨迹比较结果."""

    def as_dict(self) -> dict:
        return {
            "result": "match" if self.is_match else "mismatch",
            "mismatches": [_mismatch_dict(item) for item in self.mismatches],
        }


def _mismatch_dict(item: Mismatch) -> dict:
    return {
        "rule": item.rule,
        "direction": item.direction,
        "index": item.index,
        "expected": str(item.expected),
        "actual": str(item.actual),
    }


class StrictComparator(Comparator):
    """逐事件比较, 忽略记录序号."""

    def __init__(self, protocol: str) -> None:
        self.protocol = protocol

    def compare(
        self,
        direction: str,
        expected: TraceEvents,
        actual: TraceEvents,
    ) -> list[Mismatch]:
        return strict_compare(direction, expected, actual, event_key)


def event_key(event: TraceEvent) -> tuple:
    """比较用的稳定键; 不含记录序号与方向."""
    return (
        event.protocol,
        event.kind,
        event.fields,
        event.offset,
        event.length,
    )


def compare_logs(
    left: EventLog,
    right: EventLog,
    normalizers: TraceNormalizers,
    comparators: dict[str, Comparator],
) -> DiffReport:
    """归一化两份事件日志后比较协议轨迹."""
    return compare(
        normalize(left, normalizers),
        normalize(right, normalizers),
        comparators,
    )


def _protocol_order(
    events: TraceEvents,
) -> StrValues:
    """按归一化事件顺序折叠连续同协议事件, 保留跨协议相对次序."""
    order: list[str] = []
    for event in events:
        if not order or order[-1] != event.protocol:
            order.append(event.protocol)
    return tuple(order)


def _compare_protocol_order(
    direction: str,
    expected: TraceEvents,
    actual: TraceEvents,
) -> list[Mismatch]:
    expected_order = _protocol_order(expected)
    actual_order = _protocol_order(actual)
    if expected_order == actual_order:
        return []
    return [
        Mismatch(
            "sequence.protocol",
            direction,
            0,
            expected_order,
            actual_order,
        )
    ]


def compare(
    left: ProtocolTrace,
    right: ProtocolTrace,
    comparators: dict[str, Comparator],
) -> DiffReport:
    """按方向与协议比较两份轨迹."""
    mismatches: list[Mismatch] = []
    left_dirs = set(left.directions)
    right_dirs = set(right.directions)
    mismatches.extend(
        Mismatch("direction.missing", direction, 0, direction, None)
        for direction in sorted(left_dirs - right_dirs)
    )
    mismatches.extend(
        Mismatch("direction.extra", direction, 0, None, direction)
        for direction in sorted(right_dirs - left_dirs)
    )
    for direction in sorted(left_dirs & right_dirs):
        left_events = left.directions[direction]
        right_events = right.directions[direction]
        mismatches.extend(
            _compare_protocol_order(direction, left_events, right_events)
        )
        protocols = {event.protocol for event in left_events}
        protocols |= {event.protocol for event in right_events}
        for protocol in sorted(protocols):
            left_group = tuple(
                event for event in left_events if event.protocol == protocol
            )
            right_group = tuple(
                event for event in right_events if event.protocol == protocol
            )
            comparator = comparators.get(protocol)
            if comparator is None:
                comparator = StrictComparator(protocol)
            mismatches.extend(
                comparator.compare(direction, left_group, right_group)
            )
    return DiffReport(tuple(mismatches))


__all__ = [
    "DiffReport",
    "Mismatch",
    "StrictComparator",
    "compare",
    "compare_logs",
    "event_key",
]
