# SPDX-LICENSE-IDENTIFIER: MIT
"""离线解析物理内存执行轨迹并计算代码覆盖率."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass

from pyremu.trace.archive import BlockTraceData
from pyremu.trace.record import BlockTraceRecord


@dataclass(frozen=True, slots=True)
class CoverageReport:
    """按物理基本块去重后的代码覆盖统计."""

    blocks: tuple[BlockTraceRecord, ...]
    event_count: int
    covered_bytes: int
    dropped: int
    hart_event_counts: tuple[tuple[int, int], ...]
    expected_block_count: int | None = None
    covered_expected_count: int = 0
    coverage_ratio: float | None = None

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

    def to_summary_json(self) -> dict:
        """返回不含逐块列表的覆盖统计摘要."""
        return {
            "block_count": self.block_count,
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
        for record in data.records:
            hart_counts[record.hart_id] += 1
            previous = by_pc.get(record.pc)
            if previous is None or record.length > previous.length:
                by_pc[record.pc] = record
        blocks = tuple(by_pc[pc] for pc in sorted(by_pc))
        covered_bytes = sum(block.length for block in blocks)
        if known_blocks is None:
            return cls(
                blocks=blocks,
                event_count=len(data.records),
                covered_bytes=covered_bytes,
                dropped=data.dropped,
                hart_event_counts=tuple(sorted(hart_counts.items())),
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
        )


__all__ = ["CoverageReport"]
