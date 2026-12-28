# SPDX-LICENSE-IDENTIFIER: MIT
"""离线解析物理内存执行轨迹并计算代码覆盖率."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from contextlib import suppress
from dataclasses import dataclass, replace
from pathlib import Path

from pyremu.basic_types import AddrRangeSet, IntPair
from pyremu.trace.archive import (
    BlockTraceArchive,
    BlockTraceData,
    BlockTraceRecords,
    TraceFormatError,
)
from pyremu.trace.record import BlockTraceRecord

BlockTransition = IntPair
BlockTransitions = tuple[BlockTransition, ...]
HartEventCount = IntPair
HartEventCounts = tuple[HartEventCount, ...]


@dataclass(frozen=True, slots=True)
class CoverageUpdate:
    """一轮覆盖反馈的基本块与迁移字段.

    blocks 为基本块起始物理地址集合; transitions 为同一 hart 内相邻基本块的
    物理地址对集合. 两者分开保存, 不构造混合键.
    """

    blocks: frozenset[int] = frozenset()
    transitions: frozenset[BlockTransition] = frozenset()

    def filter_ranges(self, ranges: AddrRangeSet) -> CoverageUpdate:
        """仅保留落入 ranges 的基本块及其两端均落入 ranges 的迁移."""
        blocks = frozenset(pc for pc in self.blocks if ranges.contains(pc))
        transitions = frozenset(
            (source, destination)
            for source, destination in self.transitions
            if ranges.contains(source) and ranges.contains(destination)
        )
        return CoverageUpdate(blocks=blocks, transitions=transitions)

    @classmethod
    def from_reports(
        cls,
        reports: Iterable[CoverageReport],
    ) -> CoverageUpdate:
        """合并若干覆盖报告的基本块与迁移."""
        blocks: set[int] = set()
        transitions: set[BlockTransition] = set()
        for report in reports:
            update = report.update
            blocks.update(update.blocks)
            transitions.update(update.transitions)
        return cls(
            blocks=frozenset(blocks),
            transitions=frozenset(transitions),
        )


@dataclass(frozen=True, slots=True)
class CoverageReport:
    """按物理基本块去重后的代码覆盖统计."""

    blocks: BlockTraceRecords
    event_count: int
    covered_bytes: int
    dropped: int
    hart_event_counts: HartEventCounts
    expected_block_count: int | None = None
    covered_expected_count: int = 0
    coverage_ratio: float | None = None
    transitions: BlockTransitions = ()

    @property
    def block_count(self) -> int:
        return len(self.blocks)

    @property
    def block_addresses(self) -> frozenset[int]:
        """返回去重后的基本块起始物理地址集合."""
        return frozenset(block.pc for block in self.blocks)

    @property
    def block_tokens(self) -> frozenset[str]:
        """返回按基本块起始物理地址生成的覆盖 token 集合."""
        return frozenset(f"block:0x{block.pc:016x}" for block in self.blocks)

    @property
    def transition_tokens(self) -> frozenset[str]:
        """返回基本块迁移的可读覆盖 token 集合."""
        return frozenset(
            f"edge:0x{source:016x}->0x{destination:016x}"
            for source, destination in self.transitions
        )

    @property
    def update(self) -> CoverageUpdate:
        """返回供策略使用的结构化覆盖反馈."""
        return CoverageUpdate(
            blocks=self.block_addresses,
            transitions=frozenset(self.transitions),
        )

    def filter_ranges(self, ranges: AddrRangeSet) -> CoverageReport:
        """仅保留落入 ranges 的基本块及其两端均落入 ranges 的迁移."""
        blocks = tuple(
            block for block in self.blocks if ranges.contains(block.pc)
        )
        transitions = tuple(
            (source, destination)
            for source, destination in self.transitions
            if ranges.contains(source) and ranges.contains(destination)
        )
        return replace(
            self,
            blocks=blocks,
            covered_bytes=sum(block.length for block in blocks),
            transitions=transitions,
        )

    def to_summary_json(self) -> dict:
        """返回不含逐块列表的覆盖统计摘要."""
        return {
            "block_count": self.block_count,
            "transition_count": len(self.transitions),
            "event_count": self.event_count,
            "covered_bytes": self.covered_bytes,
            "dropped": self.dropped,
            "hart_event_counts": [
                {"hart_id": hart, "events": count}
                for hart, count in self.hart_event_counts
            ],
            "expected_block_count": self.expected_block_count,
            "covered_expected_count": self.covered_expected_count,
            "coverage_ratio": self.coverage_ratio,
        }

    def to_json(self) -> dict:
        return {
            **self.to_summary_json(),
            "blocks": [block.to_json() for block in self.blocks],
        }

    @classmethod
    def read_trace(
        cls,
        path: Path,
        ranges: AddrRangeSet | None = None,
    ) -> CoverageReport | None:
        """读取轨迹文件并生成覆盖报告; 文件缺失或格式错误时返回 None."""
        if not path.is_file():
            return None
        with suppress(OSError, TraceFormatError):
            data = BlockTraceArchive(path).load()
            if ranges is None:
                return cls.from_trace(data)
            return cls.from_trace_ranges(data, ranges)
        return None

    @classmethod
    def from_trace(
        cls,
        data: BlockTraceData,
        known_blocks: Iterable[int] | None = None,
    ) -> CoverageReport:
        """由轨迹生成覆盖率报告.

        known_blocks 给出静态分析得到的全部基本块起始物理地址; 未给出时只统计
        已执行基本块与字节数, coverage_ratio 为 None.
        """
        by_pc: dict[int, BlockTraceRecord] = {}
        hart_counts: Counter[int] = Counter()
        last_pc: dict[int, int] = {}
        transitions: set[BlockTransition] = set()
        for record in data.records:
            hart_counts[record.hart_id] += 1
            previous_pc = last_pc.get(record.hart_id)
            if previous_pc is not None:
                transitions.add((previous_pc, record.pc))
            last_pc[record.hart_id] = record.pc
            previous = by_pc.get(record.pc)
            if previous is None or record.length > previous.length:
                by_pc[record.pc] = record
        blocks = tuple(by_pc[pc] for pc in sorted(by_pc))
        ordered_transitions = tuple(sorted(transitions))
        covered_bytes = sum(block.length for block in blocks)
        if known_blocks is None:
            return cls(
                blocks=blocks,
                event_count=len(data.records),
                covered_bytes=covered_bytes,
                dropped=data.dropped,
                hart_event_counts=tuple(sorted(hart_counts.items())),
                transitions=ordered_transitions,
            )
        expected = set(known_blocks)
        covered_expected = len(expected.intersection(by_pc))
        ratio = covered_expected / len(expected) if expected else 0.0
        return cls(
            blocks=blocks,
            event_count=len(data.records),
            covered_bytes=covered_bytes,
            dropped=data.dropped,
            hart_event_counts=tuple(sorted(hart_counts.items())),
            expected_block_count=len(expected),
            covered_expected_count=covered_expected,
            coverage_ratio=ratio,
            transitions=ordered_transitions,
        )

    @classmethod
    def from_trace_ranges(
        cls,
        data: BlockTraceData,
        ranges: AddrRangeSet,
    ) -> CoverageReport:
        """仅统计落入 ranges 的基本块, 并丢弃经过范围外记录的迁移."""
        by_pc: dict[int, BlockTraceRecord] = {}
        hart_counts: Counter[int] = Counter()
        last_pc: dict[int, int] = {}
        transitions: set[BlockTransition] = set()
        for record in data.records:
            if not ranges.contains(record.pc):
                last_pc.pop(record.hart_id, None)
                continue
            hart_counts[record.hart_id] += 1
            previous_pc = last_pc.get(record.hart_id)
            if previous_pc is not None:
                transitions.add((previous_pc, record.pc))
            last_pc[record.hart_id] = record.pc
            previous = by_pc.get(record.pc)
            if previous is None or record.length > previous.length:
                by_pc[record.pc] = record
        blocks = tuple(by_pc[pc] for pc in sorted(by_pc))
        return cls(
            blocks=blocks,
            event_count=sum(hart_counts.values()),
            covered_bytes=sum(block.length for block in blocks),
            dropped=data.dropped,
            hart_event_counts=tuple(sorted(hart_counts.items())),
            transitions=tuple(sorted(transitions)),
        )


__all__ = ["CoverageReport", "CoverageUpdate"]
