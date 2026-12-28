"""按窗口随机游走的链路策略."""

from __future__ import annotations

from dataclasses import dataclass, field
import threading

from pyremu.basic_types import Counter, FloatValues, IntPair
from pyremu.proto_diff.fuzz.policy.link import LinkPolicy
from pyremu.proto_diff.fuzz.policy.source import (
    LinkDecision,
    PolicyHooks,
)
from pyremu.proto_diff.semantics import SemanticFeedback
from pyremu.utils.math import walk_weights
from pyremu.utils.rand import seeded_rng


@dataclass
class RandomWalkPolicy(PolicyHooks):
    """
    随机游走策略.
    每 ``window`` 帧推进一次: 每个权重加上 ``[-step, step]`` 的均匀增量,
    下限截断为零, 选中动作时再按权重总和归一化. 随机流由基础 seed、方向与
    窗口号决定, 因此同一 seed 与帧序列可以精确重放.
    """

    base: LinkPolicy
    window: int = 256
    step: float = 2.0
    _lock: threading.Lock = field(
        default_factory=threading.Lock, init=False, repr=False
    )
    _state: dict[IntPair, FloatValues] = field(
        default_factory=dict, init=False, repr=False
    )
    _round_counter: Counter = field(
        default_factory=Counter, init=False, repr=False
    )

    def __post_init__(self) -> None:
        if self.window <= 0 or self.step < 0.0:
            raise ValueError("window/step 必须为正整数")

    @property
    def seed(self) -> int:
        return self.base.seed

    @property
    def mutations(self) -> tuple:
        return self.base.mutations

    @property
    def _round(self) -> int:
        """当前轮次编号; 首次调用 start_round 前与首次调用时均为 0."""
        return max(self._round_counter.value - 1, 0)

    def event_for(
        self,
        direction: str,
        index: int,
        frame: bytes,
    ) -> LinkDecision | None:
        weights = self.current_weights(direction, index)
        return self.base.event_for_weights(direction, index, frame, weights)

    def start_round(self) -> None:
        """开始新一轮, 清空窗口状态与可重放历史."""
        self._state.clear()
        self._round_counter()
        self.base.start_round()

    def observe(
        self,
        direction: str,
        index: int,
        frame: bytes,
        records: tuple,
    ) -> None:
        self.base.observe(direction, index, frame, records)

    def on_feedback(self, feedback: SemanticFeedback) -> None:
        pass

    def to_json(self) -> dict:
        return {
            "mode": "walk",
            "round": self._round,
            "window": self.window,
            "step": self.step,
            "base": self.base.to_json(),
        }

    def current_weights(self, direction: str, index: int) -> FloatValues:
        """给出指定帧所处窗口的各权重, 顺序与归一化输入一致."""
        target = (max(index, 1) - 1) // self.window
        with self._lock:
            start, weights = self._state.get(direction, (0, ()))
            if not weights or target < start:
                start, weights = 0, self._base_weights()
            while start < target:
                start += 1
                rng = seeded_rng(
                    self.base.seed,
                    self._round,
                    direction,
                    start,
                )
                weights = walk_weights(weights, self.step, rng)
            self._state[direction] = (start, weights)
            return weights

    def _base_weights(self) -> FloatValues:
        return self.base.weight_values()
