# SPDX-LICENSE-IDENTIFIER: MIT
"""以协议流程捕获的报文序列作为种子序列的变异策略."""

from __future__ import annotations

from collections.abc import Callable
import random

from pyremu.proto_diff.event_log import Patch
from pyremu.proto_diff.frame_link.semantics import SemanticFeedback
from pyremu.proto_diff.fuzz.mutation import MutationRequest
from pyremu.proto_diff.fuzz.policy.decision import LinkDecision
from pyremu.proto_diff.fuzz.policy.source import PolicyHooks, PolicySource
from pyremu.proto_diff.fuzz.seed_sequence import SeedFrame, SeedSequence
from pyremu.utils.rand import seeded_rng


class SeedSequencePolicy(PolicyHooks):
    """按发送方向从种子序列选择报文替代当前帧并施加字段变异.

    种子序列由 Broker 捕获的协议流程报文构成; 当前方向存在种子报文时,
    按 ``probability`` 选择序列中的下一个报文, 将其作为目标收到的帧, 并按
    基础策略配置的变异方案修改种子报文. 未选中或缺少对应方向种子时报文
    交给基础单帧策略处理.
    """

    def __init__(
        self,
        base: PolicySource,
        sequence: SeedSequence,
        probability: float = 1.0,
        sequence_loader: Callable[[], SeedSequence] | None = None,
        allow_empty: bool = False,
    ) -> None:
        if not 0.0 <= probability <= 1.0:
            raise ValueError("probability 必须在 0 到 1 之间")
        if not sequence and sequence_loader is None and not allow_empty:
            raise ValueError("种子序列不能为空")
        self._base = base
        self._sequence = sequence
        self._probability = probability
        self._sequence_loader = sequence_loader
        self._seed = base.seed
        self._cursor = 0
        self._novel_frames: tuple[SeedFrame, ...] = ()

    @property
    def seed(self) -> int:
        return self._seed

    @property
    def sequence(self) -> SeedSequence:
        return self._sequence

    def start_round(self) -> None:
        if self._sequence_loader is not None:
            loaded = self._sequence_loader()
            if loaded:
                self._sequence = SeedSequence.merge(
                    SeedSequence(self._novel_frames), loaded
                )
        self._cursor = 0
        self._base.start_round()
        self._seed = self._base.seed

    @property
    def mutations(self) -> tuple:
        return self._base.mutations

    def add_sequence(
        self,
        sequence: SeedSequence,
    ) -> None:
        """把新发现的协议流程报文加入种子池, 下一次变异优先使用."""
        if not sequence:
            return
        novel = SeedSequence.merge(sequence, SeedSequence(self._novel_frames))
        self._novel_frames = novel.frames
        self._sequence = SeedSequence.merge(novel, self._sequence)

    def event_for(
        self,
        direction: str,
        index: int,
        frame: bytes,
    ) -> LinkDecision | None:
        rng = seeded_rng(self._seed, direction, index, "seed")
        source = direction.split("->", 1)[0]
        seed_frame = (
            self._next_seed(source)
            if self._probability > 0.0 and rng.random() < self._probability
            else None
        )
        if seed_frame is None:
            return self._base.event_for(direction, index, frame)
        mutated = self._mutate(seed_frame.frame, rng)
        if mutated == frame:
            return None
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

    def on_block_coverage(self, tokens: frozenset[str]) -> None:
        """把一轮基本块覆盖转交基础策略."""
        self._base.on_block_coverage(tokens)

    def to_json(self) -> dict:
        base_json = self._base.to_json()
        return {
            "mode": "seed_sequence",
            "seed": self._seed,
            "probability": self._probability,
            "sequence_frames": len(self._sequence),
            "base": base_json,
        }

    def _next_seed(self, source: str) -> SeedFrame | None:
        frames = self._sequence.frames
        if not frames:
            return None
        for offset in range(len(frames)):
            position = (self._cursor + offset) % len(frames)
            item = frames[position]
            if item.direction == source:
                self._cursor = (position + 1) % len(frames)
                return item
        return None

    def _mutate(self, frame: bytes, rng: random.Random) -> bytes:
        mutations = self._base.mutations
        if not mutations:
            return bytes(frame)
        request: MutationRequest = mutations[rng.randrange(len(mutations))]
        patch = request.mutate(frame, rng)
        if patch is None:
            return bytes(frame)
        return (
            frame[: patch.offset]
            + patch.insert
            + frame[patch.offset + patch.delete :]
        )


__all__ = ["SeedSequencePolicy"]
