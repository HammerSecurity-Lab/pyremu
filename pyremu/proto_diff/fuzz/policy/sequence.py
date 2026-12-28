# SPDX-LICENSE-IDENTIFIER: MIT
"""帧序列级变异策略: 重放历史帧与连续故障突发."""

from __future__ import annotations

from collections import deque
import random

from pyremu.basic_types import Counter
from pyremu.proto_diff.event_log import ReplaySource
from pyremu.proto_diff.fuzz.mutation import (
    MutationRequest,
    MutationRequests,
)
from pyremu.proto_diff.fuzz.policy.source import (
    LinkDecision,
    PolicyHooks,
    PolicySource,
)
from pyremu.proto_diff.semantics import SemanticFeedback
from pyremu.trace.coverage import CoverageUpdate
from pyremu.utils.rand import seeded_rng

_BURST_ACTIONS = ("drop", "duplicate", "corrupt", "delay")
_BURST_LENGTH = (2, 4)
_BURST_DELAY_MS = 5


class SequencePolicy(PolicyHooks):
    """
    在单帧策略之上增加跨帧序列变异.

    序列变异包含两类:
    - 重放同方向历史中已投递的帧, 形成过期报文序列;
    - 连续若干帧施加同一种故障动作, 形成丢包、重复、延迟或破坏突发.
    基础单帧策略仍按原概率参与, 且其观察与语义反馈会原样转发.
    """

    def __init__(
        self,
        base: PolicySource,
        replay_probability: float = 0.0,
        burst_probability: float = 0.0,
        window: int = 8,
    ) -> None:
        if not 0.0 <= replay_probability <= 1.0:
            raise ValueError("replay_probability 必须在 0 到 1 之间")
        if not 0.0 <= burst_probability <= 1.0:
            raise ValueError("burst_probability 必须在 0 到 1 之间")
        if window <= 0:
            raise ValueError("window 必须为正整数")
        self._base = base
        self._replay_probability = replay_probability
        self._burst_probability = burst_probability
        self._window = window
        self._history: dict[str, deque[int]] = {}
        self._burst_action: str | None = None
        self._burst_remaining = 0
        self._round_counter = Counter()

    @property
    def _round(self) -> int:
        """当前轮次编号; 首次调用 start_round 前与首次调用时均为 0."""
        return max(self._round_counter.value - 1, 0)

    @property
    def seed(self) -> int:
        return self._base.seed

    @property
    def mutations(self) -> tuple:
        return self._base.mutations

    def start_round(self) -> None:
        """开始新一轮, 清空历史与未完成突发."""
        self._history.clear()
        self._burst_action = None
        self._burst_remaining = 0
        self._round_counter()
        self._base.start_round()

    def event_for(
        self,
        direction: str,
        index: int,
        frame: bytes,
    ) -> LinkDecision | None:
        rng = seeded_rng(
            self.seed,
            self._round,
            direction,
            index,
            "sequence",
        )
        decision = self._sequence_decision(direction, index, frame, rng)
        if decision is None and not self._has_active_burst:
            decision = self._base.event_for(direction, index, frame)
        if self._is_delivered(decision):
            self._remember_delivered(direction, index)
        return decision

    def observe(
        self,
        direction: str,
        index: int,
        frame: bytes,
        records: tuple,
    ) -> None:
        self._base.observe(direction, index, frame, records)

    def on_feedback(self, feedback: SemanticFeedback) -> None:
        self._base.on_feedback(feedback)

    def on_round_outcome(self, is_changed: bool) -> None:
        """把每轮离线结果转交基础策略."""
        self._base.on_round_outcome(is_changed)

    def add_sequence(self, sequence) -> None:
        """把新发现的协议流程样本转交基础策略."""
        self._base.add_sequence(sequence)

    def on_block_coverage(self, update: CoverageUpdate) -> None:
        """把一轮基本块与迁移覆盖转交基础策略."""
        self._base.on_block_coverage(update)

    def to_json(self) -> dict:
        base_json = self._base.to_json()
        return {
            "mode": "sequence",
            "seed": self.seed,
            "round": self._round,
            "replay_probability": self._replay_probability,
            "burst_probability": self._burst_probability,
            "window": self._window,
            "base": base_json,
        }

    @property
    def _has_active_burst(self) -> bool:
        return self._burst_action is not None and self._burst_remaining > 0

    def _sequence_decision(
        self,
        direction: str,
        index: int,
        frame: bytes,
        rng: random.Random,
    ) -> LinkDecision | None:
        if self._has_active_burst:
            return self._burst_decision(frame, rng)
        history = self._history.get(direction)
        if (
            history
            and self._replay_probability > 0.0
            and rng.random() < self._replay_probability
        ):
            source_index = rng.choice(tuple(history))
            return LinkDecision(
                "replay",
                replay=ReplaySource(direction, source_index),
            )
        if (
            self._burst_probability > 0.0
            and rng.random() < self._burst_probability
        ):
            return self._start_burst(frame, rng)
        return None

    def _start_burst(
        self,
        frame: bytes,
        rng: random.Random,
    ) -> LinkDecision | None:
        actions = list(_BURST_ACTIONS)
        if not self._mutations():
            actions.remove("corrupt")
        self._burst_action = actions[rng.randrange(len(actions))]
        length = rng.randint(*_BURST_LENGTH)
        self._burst_remaining = length
        return self._burst_decision(frame, rng)

    def _burst_decision(
        self,
        frame: bytes,
        rng: random.Random,
    ) -> LinkDecision | None:
        action = self._burst_action
        if action is None:
            return None
        self._burst_remaining -= 1
        if self._burst_remaining <= 0:
            self._burst_action = None
            self._burst_remaining = 0
        if action == "drop":
            return LinkDecision("drop")
        if action == "duplicate":
            return LinkDecision("duplicate")
        if action == "delay":
            return LinkDecision("delay", delay_ms=_BURST_DELAY_MS)
        if action == "corrupt":
            return self._corrupt_decision(frame, rng)
        return None

    def _corrupt_decision(
        self,
        frame: bytes,
        rng: random.Random,
    ) -> LinkDecision | None:
        mutations = self._mutations()
        if not mutations:
            return None
        request: MutationRequest = mutations[rng.randrange(len(mutations))]
        patches = request.mutate_all(frame, rng)
        if not patches:
            return None
        return LinkDecision("corrupt", patches=patches)

    def _mutations(self) -> MutationRequests:
        return self._base.mutations

    def _remember_delivered(self, direction: str, index: int) -> None:
        history = self._history.setdefault(
            direction,
            deque(maxlen=self._window),
        )
        history.append(index)

    @staticmethod
    def _is_delivered(decision: LinkDecision | None) -> bool:
        return decision is None or decision.action != "drop"


__all__ = ["SequencePolicy"]
