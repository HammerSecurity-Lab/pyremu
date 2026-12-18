# SPDX-LICENSE-IDENTIFIER: MIT
"""基本块执行轨迹记录."""

from __future__ import annotations

from dataclasses import dataclass

BLOCK_KIND_NORMAL = 0


@dataclass(frozen=True, slots=True)
class BlockTraceRecord:
    """一条基本块执行记录."""

    pc: int
    length: int
    hart_id: int
    kind: int = BLOCK_KIND_NORMAL

    def to_json(self) -> dict:
        return {
            "pc": self.pc,
            "length": self.length,
            "hart_id": self.hart_id,
            "kind": self.kind,
        }


__all__ = ["BLOCK_KIND_NORMAL", "BlockTraceRecord"]
