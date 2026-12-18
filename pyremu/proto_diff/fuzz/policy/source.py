"""运行期策略源协议."""

from __future__ import annotations

from typing import Protocol

from pyremu.proto_diff.frame_link.semantics import SemanticFeedback
from pyremu.proto_diff.fuzz.policy.decision import LinkDecision
from pyremu.proto_diff.fuzz.seed_sequence import SeedSequence


class PolicyHooks:
    """轮次挂载点的默认实现, 按需覆写具体策略."""

    def start_round(self) -> None:
        return

    def on_round_outcome(self, is_changed: bool) -> None:
        del is_changed

    def add_sequence(self, sequence: SeedSequence) -> None:
        del sequence

    def on_block_coverage(self, tokens: frozenset[str]) -> None:
        """接收一轮离线基本块覆盖 token; 默认不调整策略."""
        del tokens


class PolicySource(Protocol):
    """运行期策略源: 给出单帧动作并在投递后接收反馈."""

    @property
    def seed(self) -> int: ...

    @property
    def mutations(self) -> tuple: ...

    def start_round(self) -> None: ...

    def on_round_outcome(self, is_changed: bool) -> None: ...

    def add_sequence(self, sequence: SeedSequence) -> None: ...

    def event_for(
        self,
        direction: str,
        index: int,
        frame: bytes,
    ) -> LinkDecision | None: ...

    def observe(
        self,
        direction: str,
        index: int,
        frame: bytes,
        records: tuple,
    ) -> None: ...

    def on_feedback(self, feedback: SemanticFeedback) -> None: ...

    def on_block_coverage(self, tokens: frozenset[str]) -> None: ...

    def to_json(self) -> dict: ...
