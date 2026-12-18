"""数学工具中的算法实现."""

from __future__ import annotations

from pyremu.utils.math.algo.covering import pairwise_combinations
from pyremu.utils.math.algo.intervals import find_overlap
from pyremu.utils.math.algo.myers import (
    compare_payloads,
    content_entries,
    DiffEntry,
    DiffHunk,
    DiffOp,
    DiffOpcode,
    myers_diff_comparer,
    myers_entries,
    myers_opcodes,
    unified_diff,
)

__all__ = [
    "DiffEntry",
    "DiffHunk",
    "DiffOp",
    "DiffOpcode",
    "compare_payloads",
    "content_entries",
    "find_overlap",
    "myers_diff_comparer",
    "myers_entries",
    "myers_opcodes",
    "pairwise_combinations",
    "unified_diff",
]
