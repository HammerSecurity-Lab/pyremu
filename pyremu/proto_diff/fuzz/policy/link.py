"""固定权重的链路策略."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import random

from pyremu.basic_types import Counter, FloatValues, IntPair
from pyremu.proto_diff.event_log import ReplaySource
from pyremu.proto_diff.fuzz.mutation import (
    MutationRequest,
    MutationRequests,
)
from pyremu.proto_diff.fuzz.policy.source import (
    LinkDecision,
    PolicyHooks,
)
from pyremu.proto_diff.ops import Action
from pyremu.proto_diff.semantics import SemanticFeedback
from pyremu.utils.math import normalize_weights
from pyremu.utils.rand import seeded_rng

WeightItem = tuple[str, float]
WeightItems = tuple[WeightItem, ...]
LinkPolicies = tuple["LinkPolicy", ...]


@dataclass(frozen=True)
class LinkPolicy(PolicyHooks):
    """丢包、延迟、乱序、重复、重放与字段破坏的权重策略.

    各字段是相对权重而非概率; 事件选择时按 ``权重 / 权重之和`` 归一化.
    """

    seed: int
    loss: float = 0.0
    delay: float = 0.0
    delay_ms: IntPair = (0, 0)
    reorder: float = 0.0
    duplicate: float = 0.0
    replay: float = 0.0
    corrupt: float = 0.0
    pass_weight: float = 0.0
    mutations: MutationRequests = ()
    replay_window: int = 8
    _history: dict[str, deque[int]] = field(
        default_factory=dict, init=False, repr=False, compare=False
    )
    _round_counter: Counter = field(
        default_factory=Counter, init=False, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        for name, weight in self.weight_items():
            if weight < 0.0:
                raise ValueError(f"{name} 必须是非负权重")
        low, high = self.delay_ms
        if low < 0 or high < low:
            raise ValueError("delay_ms 必须是非负且上界不小于下界")
        if self.replay_window <= 0:
            raise ValueError("replay_window 必须为正整数")

    @property
    def _round(self) -> int:
        """当前轮次编号; 首次调用 start_round 前与首次调用时均为 0."""
        return max(self._round_counter.value - 1, 0)

    @property
    def _normalized_weights(self) -> FloatValues:
        return normalize_weights(self.weight_values())

    def weight_items(self) -> WeightItems:
        return (
            ("pass", self.pass_weight),
            ("loss", self.loss),
            ("corrupt", self.corrupt),
            ("delay", self.delay),
            ("reorder", self.reorder),
            ("duplicate", self.duplicate),
            ("replay", self.replay),
        )

    def weight_values(self) -> FloatValues:
        return tuple(weight for _name, weight in self.weight_items())

    def event_for(
        self,
        direction: str,
        index: int,
        frame: bytes,
    ) -> LinkDecision | None:
        """按策略给出这一帧的动作; 不施加动作时返回 None.

        各概率按权重归一化: 五种动作共享同一分布, 权重之和为 1 时恰好选中
        一种动作, 权重之和不为 1 时按比例缩放.
        """
        return self.event_for_weights(
            direction,
            index,
            frame,
            self._normalized_weights,
            is_normalized=True,
        )

    def event_for_weights(
        self,
        direction: str,
        index: int,
        frame: bytes,
        weights: FloatValues,
        is_normalized: bool = False,
    ) -> LinkDecision | None:
        """按给定权重给出这一帧的动作, 随机流与 ``event_for`` 相同."""
        normalized = weights if is_normalized else normalize_weights(weights)
        rng = seeded_rng(self.seed, self._round, direction, index)
        action = self._pick_action(normalized, rng)
        if action is None:
            return None
        return self._build_decision(action, direction, rng, frame)

    def _pick_action(
        self,
        normalized: FloatValues,
        rng: random.Random,
    ) -> Action | None:
        """按归一化权重选中一种动作."""
        names = tuple(name for name, _weight in self.weight_items())
        unit = rng.random()
        cumulative = 0.0
        for position, weight in enumerate(normalized):
            cumulative += weight
            if unit < cumulative:
                return _weight_action(names[position])
        for position in range(len(normalized) - 1, -1, -1):
            if normalized[position] > 0.0:
                return _weight_action(names[position])
        return None

    def _build_decision(
        self,
        action: Action,
        direction: str,
        rng: random.Random,
        frame: bytes,
    ) -> LinkDecision | None:
        delay_ms = self._sample_delay(rng)
        if action is Action.DROP:
            return LinkDecision(action.value)
        if action is Action.CORRUPT:
            return self._corrupt_decision(rng, frame, delay_ms)
        if action is Action.REPLAY:
            return self._replay_decision(direction, rng)
        return self._timed_decision(action, delay_ms)

    @staticmethod
    def _timed_decision(
        action: Action,
        delay_ms: int,
    ) -> LinkDecision | None:
        if action is Action.DUPLICATE:
            return LinkDecision(action.value, delay_ms=delay_ms)
        if action is Action.REORDER:
            return LinkDecision(action.value, delay_ms=delay_ms)
        if action is Action.DELAY and delay_ms > 0:
            return LinkDecision(action.value, delay_ms=delay_ms)
        return None

    def _replay_decision(
        self,
        direction: str,
        rng: random.Random,
    ) -> LinkDecision | None:
        history = self._history.get(direction)
        if not history:
            return None
        source = rng.choice(tuple(history))
        return LinkDecision("replay", replay=ReplaySource(direction, source))

    def _corrupt_decision(
        self,
        rng: random.Random,
        frame: bytes,
        delay_ms: int,
    ) -> LinkDecision | None:
        if not self.mutations:
            return None
        start = rng.randrange(len(self.mutations))
        for offset in range(len(self.mutations)):
            request = self.mutations[(start + offset) % len(self.mutations)]
            patches = request.mutate_all(frame, rng)
            if patches:
                return LinkDecision(
                    "corrupt",
                    patches=patches,
                    delay_ms=delay_ms,
                )
        return None

    def _sample_delay(self, rng: random.Random) -> int:
        low, high = self.delay_ms
        if high <= 0:
            return 0
        return rng.randint(max(1, low), high)

    def start_round(self) -> None:
        """开始新一轮, 清空可重放的历史帧并推进轮次."""
        self._history.clear()
        self._round_counter()

    def observe(
        self,
        direction: str,
        index: int,
        frame: bytes,
        records: tuple,
    ) -> None:
        """记录已投递的帧序号, 供重放动作选择来源."""
        if not records:
            return
        record = records[0]
        if record.action == "drop" or record.output is None:
            return
        history = self._history.setdefault(
            direction,
            deque(maxlen=self.replay_window),
        )
        if not history or history[-1] != index:
            history.append(index)

    def on_feedback(self, feedback: SemanticFeedback) -> None:
        """静态策略不根据语义反馈调整权重."""
        pass

    def to_json(self) -> dict:
        fields: dict = {
            "seed": self.seed,
            "delay_ms": list(self.delay_ms),
            "replay_window": self.replay_window,
            "mutations": [item.to_json() for item in self.mutations],
        }
        fields.update(dict(self.weight_items()))
        return fields

    @classmethod
    def from_json(cls, data: dict) -> LinkPolicy:
        delay = data.get("delay_ms", (0, 0))
        if not isinstance(delay, (list, tuple)) or len(delay) != 2:
            raise ValueError("delay_ms 必须是两个整数的列表")
        return cls(
            seed=int(data.get("seed", 0)),
            delay_ms=(int(delay[0]), int(delay[1])),
            replay_window=int(data.get("replay_window", 8)),
            mutations=tuple(
                MutationRequest.from_json(item)
                for item in data.get("mutations", ())
            ),
            pass_weight=float(data.get("pass", 0.0)),
            loss=float(data.get("loss", 0.0)),
            corrupt=float(data.get("corrupt", 0.0)),
            delay=float(data.get("delay", 0.0)),
            reorder=float(data.get("reorder", 0.0)),
            duplicate=float(data.get("duplicate", 0.0)),
            replay=float(data.get("replay", 0.0)),
        )


def _weight_action(name: str) -> Action:
    if name == "loss":
        return Action.DROP
    return Action(name)
