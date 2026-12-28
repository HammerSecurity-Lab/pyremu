# SPDX-LICENSE-IDENTIFIER: MIT
"""按语义反馈与状态覆盖更新变异方案权重的策略."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from pyremu.basic_types import Counter, FloatValues, IntValues
from pyremu.proto_diff.event_log import FrameRecord
from pyremu.proto_diff.fuzz.automaton import (
    START_STATE,
    TraceAutomaton,
)
from pyremu.proto_diff.fuzz.outcome import parse_outcome
from pyremu.proto_diff.fuzz.policy.link import LinkPolicies, LinkPolicy
from pyremu.proto_diff.fuzz.policy.source import (
    LinkDecision,
    PolicyHooks,
)
from pyremu.proto_diff.semantics import SemanticFeedback
from pyremu.proto_diff.types import FrameKey
from pyremu.trace.coverage import BlockTransition, CoverageUpdate
from pyremu.utils.rand import seeded_rng

_MAX_FRAME_ARMS = 4096
_MIN_WEIGHT = 0.05
_REJECT_DECAY = 0.5


@dataclass(slots=True)
class _Arm:
    """策略臂及其反馈统计."""

    policy: LinkPolicy
    weight: float = 1.0
    rewards: int = 0
    pulls: int = 0
    survivals: int = 0
    rejects: int = 0


@dataclass(slots=True)
class _SeenSignatures:
    """已观测到的反馈、记录与基本块覆盖签名."""

    feedback: set[tuple] = field(default_factory=set)
    records: set[str] = field(default_factory=set)
    blocks: set[int] = field(default_factory=set)
    transitions: set[BlockTransition] = field(default_factory=set)


@dataclass(slots=True)
class _RoundSelection:
    """本轮帧到策略臂的选择记录及最近活跃臂."""

    frame_arms: dict[FrameKey, int] = field(default_factory=dict)
    active_arm: int | None = None

    def bind(self, direction: str, index: int, arm_index: int) -> None:
        self.frame_arms[(direction, index)] = arm_index
        if len(self.frame_arms) > _MAX_FRAME_ARMS:
            oldest = next(iter(self.frame_arms))
            del self.frame_arms[oldest]

    def lookup(self, direction: str, index: int) -> int | None:
        return self.frame_arms.get((direction, index))

    def clear(self) -> None:
        self.frame_arms.clear()
        self.active_arm = None


class AdaptivePolicy(PolicyHooks):
    """在多个单变异方案之间按反馈新覆盖动态调整权重.

    每个策略视为多臂老虎机，
    每条臂是一个只含单一 ``MutationRequest`` 的 ``LinkPolicy``.
    每帧按当前权重确定性选择一个臂;
    观察到的语义反馈或记录覆盖出现新签名时提高产生该帧的策略臂权重.
    权重在 ``start_round`` 之间保留, 便于对同一载荷进行多轮测试.
    """

    def __init__(
        self,
        arms: LinkPolicies,
        automaton: TraceAutomaton | None = None,
    ) -> None:
        if not arms:
            raise ValueError("至少需要一个变异策略臂")
        if any(not arm.mutations for arm in arms):
            raise ValueError("每个策略臂都必须包含一个变异方案")
        self._arms = tuple(_Arm(arm) for arm in arms)
        self._seen = _SeenSignatures()
        self._selection = _RoundSelection()
        self._automaton = automaton or TraceAutomaton()
        self._automaton_state = START_STATE
        self._round_counter = Counter()

    @property
    def _round(self) -> int:
        """当前轮次编号; 首次调用 start_round 前与首次调用时均为 0."""
        return max(self._round_counter.value - 1, 0)

    @property
    def seed(self) -> int:
        return self._arms[0].policy.seed

    @property
    def arm_count(self) -> int:
        return len(self._arms)

    @property
    def weights(self) -> FloatValues:
        return tuple(arm.weight for arm in self._arms)

    @property
    def rewards(self) -> IntValues:
        return tuple(arm.rewards for arm in self._arms)

    @property
    def pulls(self) -> IntValues:
        return tuple(arm.pulls for arm in self._arms)

    @property
    def automaton(self) -> TraceAutomaton:
        return self._automaton

    @property
    def mutations(self) -> tuple:
        return tuple(arm.policy.mutations[0] for arm in self._arms)

    def start_round(self) -> None:
        """开始新一轮; 保留权重、自动机与已覆盖签名."""
        self._selection.clear()
        self._automaton_state = START_STATE
        self._round_counter()
        for arm in self._arms:
            arm.policy.start_round()

    def event_for(
        self,
        direction: str,
        index: int,
        frame: bytes,
    ) -> LinkDecision | None:
        arm_index = self._choose_arm(direction, index)
        self._selection.bind(direction, index, arm_index)
        self._arms[arm_index].pulls += 1
        return self._arms[arm_index].policy.event_for(
            direction,
            index,
            frame,
        )

    def observe(
        self,
        direction: str,
        index: int,
        frame: bytes,
        records: tuple,
    ) -> None:
        arm_index = self._selection.lookup(direction, index)
        self._selection.active_arm = arm_index
        if arm_index is None:
            return
        arm = self._arms[arm_index]
        arm.policy.observe(direction, index, frame, records)
        is_novel = False
        is_rejected = False
        for record in records:
            if self._observe_corrupt(arm_index, record):
                is_rejected = True
            if self._observe_record_tokens(record):
                is_novel = True
        if is_rejected:
            arm.rejects += 1
            self._update_weight(arm_index)
        if is_novel and not is_rejected:
            self._reward(arm_index)

    def _observe_corrupt(
        self,
        arm_index: int,
        record: FrameRecord,
    ) -> bool:
        if record.action != "corrupt":
            return False
        outcome = parse_outcome(record.output)
        if outcome is None:
            return False
        if outcome.is_early_reject:
            return True
        if outcome.status != "ok":
            return False
        baseline = parse_outcome(record.input)
        if baseline is not None and outcome.field_count < baseline.field_count:
            return False
        self._arms[arm_index].survivals += 1
        return False

    def _observe_record_tokens(self, record: FrameRecord) -> bool:
        new_tokens = set(self._record_tokens(record)) - self._seen.records
        self._seen.records.update(new_tokens)
        return bool(new_tokens)

    def on_feedback(self, feedback: SemanticFeedback) -> None:
        signature = (
            feedback.protocol,
            feedback.kind.value,
            feedback.rule,
            feedback.fields,
        )
        transition = self._automaton.extend(
            self._automaton_state,
            feedback.to_trace_event(),
        )
        self._automaton_state = transition.destination
        is_novel = transition.is_new
        if signature not in self._seen.feedback:
            self._seen.feedback.add(signature)
            is_novel = True
        if not is_novel:
            return
        arm_index = self._feedback_arm(feedback)
        if arm_index is not None:
            self._reward(arm_index)

    def on_round_outcome(self, is_changed: bool) -> None:
        """本轮出现新结果时提高最后活跃策略臂的权重."""
        active_arm = self._selection.active_arm
        if is_changed and active_arm is not None:
            self._reward(active_arm)

    def on_block_coverage(self, update: CoverageUpdate) -> None:
        """按新一轮基本块与迁移覆盖奖励当前活跃策略臂."""
        novel_blocks = update.blocks - self._seen.blocks
        novel_transitions = update.transitions - self._seen.transitions
        if not novel_blocks and not novel_transitions:
            return
        self._seen.blocks.update(novel_blocks)
        self._seen.transitions.update(novel_transitions)
        active_arm = self._selection.active_arm
        if active_arm is not None:
            self._reward(active_arm)

    def to_json(self) -> dict:
        return {
            "mode": "adaptive",
            "seed": self.seed,
            "round": self._round,
            "arms": [arm.policy.to_json() for arm in self._arms],
            "weights": [arm.weight for arm in self._arms],
            "rewards": [arm.rewards for arm in self._arms],
            "pulls": [arm.pulls for arm in self._arms],
            "survivals": [arm.survivals for arm in self._arms],
            "rejects": [arm.rejects for arm in self._arms],
            "automaton_edges": len(self._automaton.edges),
            "automaton_states": len(self._automaton.states),
            "block_coverage": len(self._seen.blocks),
            "transition_coverage": len(self._seen.transitions),
        }

    def _feedback_arm(self, feedback: SemanticFeedback) -> int | None:
        if (
            feedback.request_direction is not None
            and feedback.request_frame is not None
        ):
            arm_index = self._selection.lookup(
                feedback.request_direction,
                feedback.request_frame,
            )
            if arm_index is not None:
                return arm_index
        return self._selection.active_arm

    def _reward(self, arm_index: int) -> None:
        self._arms[arm_index].rewards += 1
        self._update_weight(arm_index)

    def _update_weight(self, arm_index: int) -> None:
        arm = self._arms[arm_index]
        score = 1.0 + float(arm.rewards)
        score += 0.05 * float(arm.survivals)
        score *= _REJECT_DECAY**arm.rejects
        arm.weight = max(_MIN_WEIGHT, score)

    def _choose_arm(self, direction: str, index: int) -> int:
        total = sum(arm.weight for arm in self._arms)
        unit = (
            seeded_rng(
                self.seed,
                self._round,
                direction,
                index,
                "adaptive",
            ).random()
            * total
        )
        cumulative = 0.0
        for arm_index, arm in enumerate(self._arms):
            cumulative += arm.weight
            if unit < cumulative:
                return arm_index
        return len(self._arms) - 1

    @staticmethod
    def _record_tokens(record: FrameRecord) -> Iterator[str]:
        yield f"action:{record.action}"
        for patch in record.patches:
            yield f"patch:{patch.operation or 'unknown'}"
        if record.output is not None:
            yield from AdaptivePolicy._flatten_tokens("", record.output)

    @staticmethod
    def _flatten_tokens(
        prefix: str,
        value: Any,
    ) -> Iterator[str]:
        if isinstance(value, dict):
            for key in sorted(value):
                child = f"{prefix}.{key}" if prefix else str(key)
                yield from AdaptivePolicy._flatten_tokens(child, value[key])
            return
        if isinstance(value, list):
            if not value:
                yield f"{prefix}=empty"
                return
            yield f"{prefix}=count:{min(len(value), 16)}"
            for index, item in enumerate(value[:16]):
                yield from AdaptivePolicy._flatten_tokens(
                    f"{prefix}[{index}]", item
                )
            return
        if isinstance(value, bool):
            yield f"{prefix}={value}"
        elif isinstance(value, str):
            yield f"{prefix}={'text' if len(value) > 64 else value}"
        elif isinstance(value, int):
            token = value if -1 <= value <= 255 else "large"
            yield f"{prefix}={token}"
        else:
            yield f"{prefix}=other"


__all__ = ["AdaptivePolicy"]
