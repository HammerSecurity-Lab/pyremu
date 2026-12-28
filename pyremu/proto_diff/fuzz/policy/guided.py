"""按每轮离线结果调整变异方案与方向的限时模糊测试策略."""

from __future__ import annotations

from dataclasses import replace
from enum import IntFlag

from pyremu.basic_types import Counter, IntPair
from pyremu.proto_diff.fuzz.mutation import (
    MutationRequest,
    MutationRequests,
)
from pyremu.proto_diff.fuzz.outcome import parse_outcome
from pyremu.proto_diff.fuzz.policy.link import LinkPolicy
from pyremu.proto_diff.fuzz.policy.random_walk import RandomWalkPolicy
from pyremu.proto_diff.fuzz.policy.source import (
    LinkDecision,
    PolicyHooks,
    PolicySource,
)
from pyremu.proto_diff.fuzz.seed_sequence import SeedFrame, SeedSequence
from pyremu.proto_diff.ops import (
    Patch,
)
from pyremu.proto_diff.semantics import SemanticFeedback
from pyremu.trace.coverage import CoverageUpdate
from pyremu.utils.rand import seeded_rng

PolicyArms = tuple[MutationRequest | None, ...]


class _RoundState(IntFlag):
    """当前轮次的进度与解析状态位."""

    NONE = 0
    APPLIED = 1
    NEW_FEEDBACK = 2
    NEW_COVERAGE = 4
    EARLY_REJECT = 8
    PARSE_SURVIVAL = 16


class GuidedPolicy(PolicyHooks):
    """在单个变异方案与方向之间按每轮结果变化转移的策略.

    模板提供动作权重与基础种子; 每个变异方案构成一轮的候选策略.
    本轮产生新的结果变化或语义反馈签名时保持当前方案并推进方向编号,
    通过改变种子改变该方案在本轮中的随机选择; 否则切换到下一个方案.
    每个方案在开启 corrupt 权重时于本轮首个可变异帧上至少应用一次, 使
    每轮都实际覆盖所选方案, 不被其他链路动作的概率稀释. 新发现的样本
    序列加入后, 优先以这些样本报文替代当前帧并施加所选方案变异.
    """

    def __init__(
        self,
        template: LinkPolicy,
        walk_window: int = 0,
        walk_step: float = 0.0,
    ) -> None:
        if walk_window < 0 or walk_step < 0.0:
            raise ValueError("walk_window/walk_step 必须为非负数")
        self._template = template
        self._walk_window = walk_window
        self._walk_step = walk_step
        mutations = template.mutations
        self._multi_arms: PolicyArms = mutations if mutations else (None,)
        self.curr_idx = 0
        self._direction_counter = Counter()
        self._round_counter = Counter()
        self._active: PolicySource | None = None
        self._state = _RoundState.NONE
        self._samples = SeedSequence()
        self._sample_cursor = 0
        self._feedback_signatures: set[tuple] = set()
        self._seen_blocks: set[int] = set()
        self._seen_transitions: set[IntPair] = set()
        self._parse_survivals = Counter()
        self._parse_rejects = Counter()

    @property
    def _round(self) -> int:
        """当前轮次编号; 首次调用 start_round 前与首次调用时均为 0."""
        return max(self._round_counter.value - 1, 0)

    @property
    def seed(self) -> int:
        return (
            self._template.seed
            + self._direction_counter.value * 0x9E3779B1
            + self._round
        )

    @property
    def mutations(self) -> MutationRequests:
        current = self._multi_arms[self.curr_idx]
        if current is None:
            return self._template.mutations
        return (current,)

    @property
    def arm_count(self) -> int:
        return len(self._multi_arms)

    @property
    def current_arm(self) -> int:
        return self.curr_idx

    @property
    def current_direction(self) -> int:
        return self._direction_counter.value

    def start_round(self) -> None:
        self._state = _RoundState.NONE
        self._sample_cursor = 0
        self._round_counter()
        self._active = self._build_active()
        self._active.start_round()

    def add_sequence(self, sequence: SeedSequence) -> None:
        """把新发现的协议流程样本加入样本池."""
        if sequence:
            self._samples = SeedSequence.merge(sequence, self._samples)

    def event_for(
        self,
        direction: str,
        index: int,
        frame: bytes,
    ) -> LinkDecision | None:
        sample = self._sample_mutation(direction, index, frame)
        if sample is not None:
            return sample
        forced = self._forced_mutation(direction, index, frame)
        if forced is not None:
            return forced
        return self._delegate().event_for(direction, index, frame)

    def _sample_mutation(
        self,
        direction: str,
        index: int,
        frame: bytes,
    ) -> LinkDecision | None:
        if not self._samples or self._template.corrupt <= 0.0:
            return None
        current = self._multi_arms[self.curr_idx]
        if current is None:
            return None
        source = direction.split("->", 1)[0]
        seed_frame = self._next_sample(source)
        if seed_frame is None:
            return None
        rng = seeded_rng(self.seed, direction, index, "sample")
        patch = current.mutate(seed_frame.frame, rng)
        if patch is None:
            return None
        mutated = (
            seed_frame.frame[: patch.offset]
            + patch.insert
            + seed_frame.frame[patch.offset + patch.delete :]
        )
        if mutated == frame:
            return None
        self._state |= _RoundState.APPLIED
        p = Patch(
            offset=0,
            delete=len(frame),
            insert=mutated,
            operation="seed",
            field=current.field_span_label,
        )
        return LinkDecision(
            "corrupt",
            patches=(p,),
        )

    def _next_sample(self, source: str) -> SeedFrame | None:
        frames = self._samples.frames
        if not frames:
            return None
        for offset in range(len(frames)):
            position = (self._sample_cursor + offset) % len(frames)
            item = frames[position]
            if item.direction == source:
                self._sample_cursor = (position + 1) % len(frames)
                return item
        return None

    def _forced_mutation(
        self,
        direction: str,
        index: int,
        frame: bytes,
    ) -> LinkDecision | None:
        if self._state & _RoundState.APPLIED or self._template.corrupt <= 0.0:
            return None
        arm = self._multi_arms[self.curr_idx]
        if arm is None:
            return None
        rng = seeded_rng(self.seed, direction, index, "guided")
        patches = arm.mutate_all(frame, rng)
        if not patches:
            return None
        self._state |= _RoundState.APPLIED
        return LinkDecision("corrupt", patches=patches)

    def observe(
        self,
        direction: str,
        index: int,
        frame: bytes,
        records: tuple,
    ) -> None:
        self._delegate().observe(direction, index, frame, records)
        for record in records:
            if record.action != "corrupt":
                continue
            outcome = parse_outcome(record.output)
            baseline = parse_outcome(record.input)
            if outcome is None:
                continue
            if outcome.is_early_reject:
                self._state |= _RoundState.EARLY_REJECT
                self._parse_rejects()
            elif outcome.status == "ok" and (
                baseline is None or outcome.field_count >= baseline.field_count
            ):
                self._state |= _RoundState.PARSE_SURVIVAL
                self._parse_survivals()

    def on_feedback(self, feedback: SemanticFeedback) -> None:
        signature = (
            feedback.protocol,
            feedback.kind.value,
            feedback.rule,
            feedback.fields,
        )
        if signature not in self._feedback_signatures:
            self._feedback_signatures.add(signature)
            self._state |= _RoundState.NEW_FEEDBACK
        self._delegate().on_feedback(feedback)

    def on_block_coverage(self, update: CoverageUpdate) -> None:
        """新基本块或迁移覆盖与语义反馈一样视为本轮有效探索."""
        novel_blocks = update.blocks - self._seen_blocks
        novel_transitions = update.transitions - self._seen_transitions
        if novel_blocks or novel_transitions:
            self._seen_blocks.update(novel_blocks)
            self._seen_transitions.update(novel_transitions)
            self._state |= _RoundState.NEW_COVERAGE

    def on_round_outcome(self, is_changed: bool) -> None:
        """按本轮是否产生新的结果变化或语义反馈决定下一轮的方案与方向."""
        if self._state & (_RoundState.NEW_FEEDBACK | _RoundState.NEW_COVERAGE):
            is_changed = True
        if (
            self._state & _RoundState.EARLY_REJECT
            and not self._state & _RoundState.PARSE_SURVIVAL
        ):
            is_changed = False
        self._state &= _RoundState.APPLIED
        self._direction_counter()
        if not is_changed:
            self.curr_idx = (self.curr_idx + 1) % self.arm_count

    def to_json(self) -> dict:
        return {
            "mode": "guided",
            "seed": self.seed,
            "round": self._round,
            "arm_count": self.arm_count,
            "current_arm": self.current_arm,
            "current_direction": self._direction_counter.value,
            "template": self._template.to_json(),
            "walk_window": self._walk_window,
            "walk_step": self._walk_step,
            "block_coverage": len(self._seen_blocks),
            "transition_coverage": len(self._seen_transitions),
            "parse_survivals": self._parse_survivals.value,
            "parse_rejects": self._parse_rejects.value,
        }

    def _delegate(self) -> PolicySource:
        if self._active is None:
            self._active = self._build_active()
        return self._active

    def _build_active(self) -> PolicySource:
        arm = self._multi_arms[self.curr_idx]
        mutations = (arm,) if arm is not None else self._template.mutations
        base = replace(
            self._template,
            seed=self.seed,
            mutations=mutations,
        )
        if self._walk_window > 0:
            return RandomWalkPolicy(
                base=base,
                window=self._walk_window,
                step=self._walk_step,
            )
        return base


__all__ = ["GuidedPolicy"]
