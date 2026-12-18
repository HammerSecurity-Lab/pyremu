"""按每轮离线结果调整变异方案与方向的限时模糊测试策略."""

from __future__ import annotations

from dataclasses import replace

from pyremu.proto_diff.event_log import Patch
from pyremu.proto_diff.frame_link.semantics import SemanticFeedback
from pyremu.proto_diff.fuzz.mutation import MutationRequest
from pyremu.proto_diff.fuzz.policy.decision import LinkDecision
from pyremu.proto_diff.fuzz.policy.link import LinkPolicy
from pyremu.proto_diff.fuzz.policy.random_walk import RandomWalkPolicy
from pyremu.proto_diff.fuzz.policy.source import PolicyHooks, PolicySource
from pyremu.proto_diff.fuzz.seed_sequence import SeedFrame, SeedSequence
from pyremu.utils.rand import seeded_rng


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
        *,
        walk_window: int = 0,
        walk_step: float = 0.0,
    ) -> None:
        if walk_window < 0 or walk_step < 0.0:
            raise ValueError("walk_window/walk_step 必须为非负数")
        self._template = template
        self._walk_window = walk_window
        self._walk_step = walk_step
        mutations = template.mutations
        self._arms: tuple[MutationRequest | None, ...] = (
            mutations if mutations else (None,)
        )
        self._arm_index = 0
        self._direction = 0
        self._active: PolicySource | None = None
        self._has_applied_mutation = False
        self._samples = SeedSequence()
        self._sample_cursor = 0
        self._feedback_signatures: set[tuple] = set()
        self._has_new_feedback = False
        self._seen_block_coverage: set[str] = set()
        self._has_new_block_coverage = False

    @property
    def seed(self) -> int:
        return self._template.seed + self._direction

    @property
    def mutations(self) -> tuple[MutationRequest, ...]:
        current = self._arms[self._arm_index]
        if current is None:
            return self._template.mutations
        return (current,)

    @property
    def arm_count(self) -> int:
        return len(self._arms)

    @property
    def current_arm(self) -> int:
        return self._arm_index

    @property
    def current_direction(self) -> int:
        return self._direction

    def start_round(self) -> None:
        self._has_applied_mutation = False
        self._sample_cursor = 0
        self._has_new_feedback = False
        self._has_new_block_coverage = False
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
        current = self._arms[self._arm_index]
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
        self._has_applied_mutation = True
        return LinkDecision(
            "corrupt",
            patches=(
                Patch(
                    offset=0,
                    delete=len(frame),
                    insert=mutated,
                    operation="seed",
                ),
            ),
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
        if self._has_applied_mutation:
            return None
        if self._template.corrupt <= 0.0:
            return None
        arm = self._arms[self._arm_index]
        if arm is None:
            return None
        rng = seeded_rng(self.seed, direction, index, "guided")
        patches = arm.mutate_all(frame, rng)
        if not patches:
            return None
        self._has_applied_mutation = True
        return LinkDecision("corrupt", patches=patches)

    def observe(
        self,
        direction: str,
        index: int,
        frame: bytes,
        records: tuple,
    ) -> None:
        self._delegate().observe(direction, index, frame, records)

    def on_feedback(self, feedback: SemanticFeedback) -> None:
        signature = (
            feedback.protocol,
            feedback.kind.value,
            feedback.rule,
            feedback.fields,
        )
        if signature not in self._feedback_signatures:
            self._feedback_signatures.add(signature)
            self._has_new_feedback = True
        self._delegate().on_feedback(feedback)

    def on_block_coverage(self, tokens: frozenset[str]) -> None:
        """新基本块覆盖与语义反馈一样视为本轮有效探索."""
        if any(token not in self._seen_block_coverage for token in tokens):
            self._seen_block_coverage.update(tokens)
            self._has_new_block_coverage = True

    def on_round_outcome(self, is_changed: bool) -> None:
        """按本轮是否产生新的结果变化或语义反馈决定下一轮的方案与方向."""
        if self._has_new_feedback:
            is_changed = True
            self._has_new_feedback = False
        if self._has_new_block_coverage:
            is_changed = True
            self._has_new_block_coverage = False
        self._direction += 1
        if not is_changed:
            self._arm_index = (self._arm_index + 1) % len(self._arms)

    def to_json(self) -> dict:
        return {
            "mode": "guided",
            "seed": self.seed,
            "arm_count": self.arm_count,
            "current_arm": self._arm_index,
            "current_direction": self._direction,
            "template": self._template.to_json(),
            "walk_window": self._walk_window,
            "walk_step": self._walk_step,
            "block_coverage": len(self._seen_block_coverage),
        }

    def _delegate(self) -> PolicySource:
        if self._active is None:
            self._active = self._build_active()
        return self._active

    def _build_active(self) -> PolicySource:
        arm = self._arms[self._arm_index]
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
