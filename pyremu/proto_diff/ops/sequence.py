"""序号解包与重复/乱序过滤."""

from __future__ import annotations

from pyremu.basic_types import IntPair

Interval = IntPair
Intervals = list[Interval]


def unwrap_sequence(sequence: int, base: int, bits: int = 32) -> int:
    """按固定位宽把序号换算到距离 base 最近的线性坐标."""
    modulus = 1 << bits
    half = modulus >> 1
    delta = (sequence - base) & (modulus - 1)
    if delta >= half:
        delta -= modulus
    return base + delta


class SequenceFilter:
    """过滤重复序号并记录窗口内的乱序到达."""

    def __init__(self, window: int | None = None) -> None:
        if window is not None and window <= 0:
            raise ValueError("窗口必须为正整数")
        self._window = window
        self._seen: Intervals = []
        self._highest: int | None = None

    def accept(self, sequence: int) -> bool:
        """序号未见过且在窗口内时返回 True 并记录."""
        if (
            self._window is not None
            and self._highest is not None
            and sequence < self._highest - self._window
        ):
            return False
        if self._contains(sequence):
            return False
        self._insert(sequence)
        if self._highest is None or sequence > self._highest:
            self._highest = sequence
        if self._window is not None and self._highest is not None:
            cutoff = self._highest - self._window
            self._seen = _clip_intervals(self._seen, cutoff)
        return True

    def _contains(self, sequence: int) -> bool:
        return any(start <= sequence <= stop for start, stop in self._seen)

    def _insert(self, sequence: int) -> None:
        intervals = sorted(self._seen + [(sequence, sequence)])
        merged: Intervals = []
        for start, stop in intervals:
            if merged and start <= merged[-1][1] + 1:
                merged[-1] = (merged[-1][0], max(merged[-1][1], stop))
            else:
                merged.append((start, stop))
        self._seen = merged


def _clip_intervals(
    intervals: Intervals,
    cutoff: int,
) -> Intervals:
    clipped: Intervals = []
    for start, stop in intervals:
        if stop < cutoff:
            continue
        clipped.append((max(start, cutoff), stop))
    return clipped
