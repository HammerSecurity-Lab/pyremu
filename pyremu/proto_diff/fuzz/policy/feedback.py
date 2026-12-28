# SPDX-LICENSE-IDENTIFIER: MIT
"""按语义反馈选择链路策略种子的调度器."""

from __future__ import annotations

from pyremu.basic_types import Counter, StrPair
from pyremu.proto_diff.fuzz.policy.link import LinkPolicies
from pyremu.proto_diff.fuzz.policy.source import (
    LinkDecision,
    PolicyHooks,
)
from pyremu.proto_diff.semantics import SemanticFeedback


class FeedbackPolicy(PolicyHooks):
    """在一组种子策略间按语义反馈切换.

    当前种子得到新的语义反馈签名时继续使用该种子; 连续得到重复签名达到
    ``switch_after`` 次后切换到已覆盖签名数最少的种子. 选择过程完全由输入
    与反馈顺序决定, 不依赖宿主时间.
    """

    def __init__(
        self,
        seeds: LinkPolicies,
        switch_after: int = 8,
    ) -> None:
        if not seeds:
            raise ValueError("至少需要一个种子策略")
        if switch_after <= 0:
            raise ValueError("switch_after 必须为正整数")
        self._seeds = seeds
        self._switch_after = switch_after
        self.current_index = 0
        self._duplicates = Counter()
        self._signatures: list[set[StrPair]] = [set() for _ in seeds]
        self._selected = [Counter() for _ in seeds]

    @property
    def seed(self) -> int:
        return self._seeds[self.current_index].seed

    @property
    def mutations(self) -> tuple:
        return self._seeds[self.current_index].mutations

    def start_round(self) -> None:
        """开始新一轮, 清空各策略的可重放历史."""
        for seed in self._seeds:
            seed.start_round()

    def event_for(
        self,
        direction: str,
        index: int,
        frame: bytes,
    ) -> LinkDecision | None:
        return self._seeds[self.current_index].event_for(
            direction, index, frame
        )

    def observe(
        self,
        direction: str,
        index: int,
        frame: bytes,
        records: tuple,
    ) -> None:
        self._seeds[self.current_index].observe(
            direction, index, frame, records
        )

    def on_feedback(self, feedback: SemanticFeedback) -> None:
        """按反馈签名更新当前种子的探索状态."""
        signature = (feedback.kind.value, feedback.rule)
        covered = self._signatures[self.current_index]
        if signature not in covered:
            covered.add(signature)
            self._duplicates.reset()
            return
        if self._duplicates() + 1 >= self._switch_after:
            self._select_next()

    def _select_next(self) -> None:
        self._selected[self.current_index]()
        order = sorted(
            range(len(self._seeds)),
            key=lambda index: (
                len(self._signatures[index]),
                self._selected[index].value,
                index,
            ),
        )
        for index in order:
            if index != self.current_index:
                self.current_index = index
                break
        self._duplicates.reset()

    def to_json(self) -> dict:
        return {
            "mode": "feedback",
            "switch_after": self._switch_after,
            "current_index": self.current_index,
            "seeds": [seed.to_json() for seed in self._seeds],
        }


__all__ = ["FeedbackPolicy"]
