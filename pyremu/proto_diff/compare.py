# SPDX-LICENSE-IDENTIFIER: MIT
"""协议轨迹比较的基类与严格比较.

具体协议的语义比较由 ``pyremu.proto_diff.protocols`` 下的子类承担; 未登记
协议的比较退化为逐事件比较.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from pyremu.proto_diff.trace import ProtocolTrace, TraceEvent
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
            "mismatches": [
                {
                    "rule": item.rule,
                    "direction": item.direction,
                    "index": item.index,
                    "expected": str(item.expected),
                    "actual": str(item.actual),
                }
                for item in self.mismatches
            ],
        }


class Comparator(ABC):
    """某种协议在给定方向上的比较器."""

    protocol: str

    @abstractmethod
    def compare(
        self,
        direction: str,
        expected: tuple[TraceEvent, ...],
        actual: tuple[TraceEvent, ...],
    ) -> list[Mismatch]:
        """比较同一方向、同一协议的两组事件."""


class StrictComparator(Comparator):
    """逐事件比较, 忽略记录序号."""

    def __init__(self, protocol: str) -> None:
        self.protocol = protocol

    def compare(
        self,
        direction: str,
        expected: tuple[TraceEvent, ...],
        actual: tuple[TraceEvent, ...],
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
    "Comparator",
    "event_key",
]
