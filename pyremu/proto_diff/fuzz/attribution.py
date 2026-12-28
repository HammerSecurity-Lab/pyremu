# SPDX-LICENSE-IDENTIFIER: MIT
"""逐轮基本块覆盖增量与变异记录的归因."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path

from pyremu.basic_types import IntValues, StrValues
from pyremu.proto_diff.event_log import MutationRecords
from pyremu.proto_diff.fuzz.policy.source import (
    policy_summary,
    PolicySource,
)
from pyremu.trace.coverage import BlockTransition, CoverageUpdate
from pyremu.utils.file_ops import write_text_atomic

EdgeTargets = dict[int, IntValues]


@dataclass(frozen=True, slots=True)
class CoverageAttribution:
    """一轮新增覆盖与当轮变异记录的归因条目."""

    round_index: int
    policy: dict
    mutations: MutationRecords
    blocks: IntValues
    edges: EdgeTargets
    fields: StrValues
    operations: StrValues

    def to_json(self) -> dict:
        edges: dict[str, str | list[str]] = {}
        for source, destinations in sorted(self.edges.items()):
            values = [f"0x{target:016x}" for target in destinations]
            edges[f"0x{source:016x}"] = (
                values[0] if len(values) == 1 else values
            )
        return {
            "round": self.round_index,
            "policy": self.policy,
            "mutations": [record.to_json() for record in self.mutations],
            "blocks": [f"0x{pc:016x}" for pc in self.blocks],
            "edges": edges,
            "fields": list(self.fields),
            "operations": list(self.operations),
        }


class CoverageAttributor:
    """累积轮次覆盖并将新增基本块与转移边归因到当轮变异."""

    def __init__(self) -> None:
        self.entries: list[CoverageAttribution] = []
        self.seen_blocks: set[int] = set()
        self.seen_transitions: set[BlockTransition] = set()

    @property
    def covered_block_count(self) -> int:
        return len(self.seen_blocks)

    @property
    def covered_transition_count(self) -> int:
        return len(self.seen_transitions)

    def observe(
        self,
        round_index: int,
        update: CoverageUpdate,
        mutations: MutationRecords = (),
        policy: PolicySource | None = None,
    ) -> CoverageAttribution | None:
        """登记一轮覆盖; 仅有新增覆盖时生成归因条目."""
        has_novel_blocks = not update.blocks <= self.seen_blocks
        has_novel_transitions = not update.transitions <= self.seen_transitions
        if not has_novel_blocks and not has_novel_transitions:
            return None
        novel_blocks = sorted(update.blocks - self.seen_blocks)
        novel_transitions = sorted(update.transitions - self.seen_transitions)
        self.seen_blocks.update(update.blocks)
        self.seen_transitions.update(update.transitions)
        fields: set[str] = set()
        operations: set[str] = set()
        for record in mutations:
            fields.update(record.field_paths)
            operations.update(record.operations)
        edges: dict[int, list[int]] = {}
        for source, destination in novel_transitions:
            edges.setdefault(source, []).append(destination)
        entry = CoverageAttribution(
            round_index=round_index,
            policy=policy_summary(policy),
            mutations=tuple(mutations),
            blocks=tuple(novel_blocks),
            edges={key: tuple(value) for key, value in edges.items()},
            fields=tuple(sorted(fields)),
            operations=tuple(sorted(operations)),
        )
        self.entries.append(entry)
        return entry

    def to_json(self) -> dict:
        return {
            "entries": [entry.to_json() for entry in self.entries],
            "covered_block_count": len(self.seen_blocks),
            "covered_transition_count": len(self.seen_transitions),
        }

    def write_json(self, path: Path) -> None:
        """将归因结果写入 JSON 文件."""
        write_text_atomic(
            path,
            json.dumps(self.to_json(), ensure_ascii=False, indent=2) + "\n",
        )


__all__ = ["CoverageAttribution", "CoverageAttributor"]
