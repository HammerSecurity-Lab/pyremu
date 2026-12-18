# SPDX-LICENSE-IDENTIFIER: MIT
"""按语义反馈与状态覆盖更新变异方案权重的策略."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from pyremu.proto_diff.event_log import FrameRecord
from pyremu.proto_diff.frame_link.semantics import SemanticFeedback
from pyremu.proto_diff.fuzz.automaton import (
    START_STATE,
    TraceAutomaton,
)
from pyremu.proto_diff.fuzz.policy.decision import LinkDecision
from pyremu.proto_diff.fuzz.policy.link import LinkPolicy
from pyremu.proto_diff.fuzz.policy.source import PolicyHooks
from pyremu.utils.rand import seeded_rng

_MAX_FRAME_ARMS = 4096


class AdaptivePolicy(PolicyHooks):
    """在多个单变异方案之间按反馈新覆盖动态调整权重.

    每个策略臂是一个只含单一 ``MutationRequest`` 的 ``LinkPolicy``. 每帧按
    当前权重确定性选择一个臂; 观察到的语义反馈或记录覆盖出现新签名时提高
    产生该帧的策略臂权重. 权重在 ``start_round`` 之间保留, 便于对同一载荷
    进行多轮测试.
    """

    def __init__(
        self,
        arms: tuple[LinkPolicy, ...],
        automaton: TraceAutomaton | None = None,
    ) -> None:
        if not arms:
            raise ValueError("至少需要一个变异策略臂")
        if any(not arm.mutations for arm in arms):
            raise ValueError("每个策略臂都必须包含一个变异方案")
        self._arms = arms
        self._weights = [1.0 for _ in arms]
        self._rewards = [0 for _ in arms]
        self._pulls = [0 for _ in arms]
        self._seen_feedback: set[tuple] = set()
        self._seen_records: set[str] = set()
        self._seen_blocks: set[str] = set()
        self._frame_arms: dict[tuple[str, int], int] = {}
        self._active_arm: int | None = None
        self._automaton = automaton or TraceAutomaton()
        self._automaton_state = START_STATE

    @property
    def seed(self) -> int:
        return self._arms[0].seed

    @property
    def arm_count(self) -> int:
        return len(self._arms)

    @property
    def weights(self) -> tuple[float, ...]:
        return tuple(self._weights)

    @property
    def rewards(self) -> tuple[int, ...]:
        return tuple(self._rewards)

    @property
    def pulls(self) -> tuple[int, ...]:
        return tuple(self._pulls)

    @property
    def automaton(self) -> TraceAutomaton:
        return self._automaton

    @property
    def mutations(self) -> tuple:
        return tuple(arm.mutations[0] for arm in self._arms)

    def start_round(self) -> None:
        """开始新一轮; 保留权重、自动机与已覆盖签名."""
        self._frame_arms.clear()
        self._active_arm = None
        self._automaton_state = START_STATE
        for arm in self._arms:
            arm.start_round()

    def event_for(
        self,
        direction: str,
        index: int,
        frame: bytes,
    ) -> LinkDecision | None:
        arm_index = self._choose_arm(direction, index)
        self._frame_arms[(direction, index)] = arm_index
        self._pulls[arm_index] += 1
        if len(self._frame_arms) > _MAX_FRAME_ARMS:
            oldest = next(iter(self._frame_arms))
            del self._frame_arms[oldest]
        return self._arms[arm_index].event_for(direction, index, frame)

    def observe(
        self,
        direction: str,
        index: int,
        frame: bytes,
        records: tuple,
    ) -> None:
        arm_index = self._frame_arms.get((direction, index))
        self._active_arm = arm_index
        if arm_index is None:
            return
        self._arms[arm_index].observe(direction, index, frame, records)
        is_novel = False
        for record in records:
            for token in self._record_tokens(record):
                if token in self._seen_records:
                    continue
                self._seen_records.add(token)
                is_novel = True
        if is_novel:
            self._reward(arm_index)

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
        if signature not in self._seen_feedback:
            self._seen_feedback.add(signature)
            is_novel = True
        if not is_novel:
            return
        arm_index = self._feedback_arm(feedback)
        if arm_index is not None:
            self._reward(arm_index)

    def on_block_coverage(self, tokens: frozenset[str]) -> None:
        """按新一轮基本块覆盖奖励当前活跃策略臂."""
        novel = tokens - self._seen_blocks
        if not novel:
            return
        self._seen_blocks.update(novel)
        if self._active_arm is not None:
            self._reward(self._active_arm)

    def to_json(self) -> dict:
        return {
            "mode": "adaptive",
            "seed": self.seed,
            "arms": [arm.to_json() for arm in self._arms],
            "weights": list(self._weights),
            "rewards": list(self._rewards),
            "pulls": list(self._pulls),
            "automaton_edges": len(self._automaton.edges),
            "automaton_states": len(self._automaton.states),
            "block_coverage": len(self._seen_blocks),
        }

    def _feedback_arm(self, feedback: SemanticFeedback) -> int | None:
        if (
            feedback.request_direction is not None
            and feedback.request_frame is not None
        ):
            arm_index = self._frame_arms.get(
                (feedback.request_direction, feedback.request_frame)
            )
            if arm_index is not None:
                return arm_index
        return self._active_arm

    def _reward(self, arm_index: int) -> None:
        self._rewards[arm_index] += 1
        self._weights[arm_index] = 1.0 + float(self._rewards[arm_index])

    def _choose_arm(self, direction: str, index: int) -> int:
        total = sum(self._weights)
        unit = (
            seeded_rng(self.seed, direction, index, "adaptive").random() * total
        )
        cumulative = 0.0
        for arm_index, weight in enumerate(self._weights):
            cumulative += weight
            if unit < cumulative:
                return arm_index
        return len(self._weights) - 1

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
