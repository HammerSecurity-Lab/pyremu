# SPDX-LICENSE-IDENTIFIER: MIT
"""以协议流程捕获的报文序列作为种子序列的变异策略."""

from __future__ import annotations

from collections.abc import Callable

from pyremu.basic_types import Counter
from pyremu.proto_diff.fuzz.automaton import TraceAutomaton
from pyremu.proto_diff.fuzz.mutation import MutationRequest
from pyremu.proto_diff.fuzz.policy.source import (
    LinkDecision,
    PolicyHooks,
    PolicySource,
)
from pyremu.proto_diff.fuzz.seed_editor import SeedSequenceEditor
from pyremu.proto_diff.fuzz.seed_sequence import (
    SeedFrame,
    SeedFrames,
    SeedSequence,
    SeedSequenceProbability,
    SequenceMutation,
)
from pyremu.proto_diff.ops import (
    Patch,
)
from pyremu.proto_diff.semantics import SemanticFeedback
from pyremu.trace.coverage import CoverageUpdate
from pyremu.utils.math import normalize_weights, sample_weighted

MutationResult = tuple[bytes, str | None]


class SeedSequencePolicy(PolicyHooks):
    """按发送方向从种子序列选择报文替代当前帧并施加字段变异.

    种子序列由 Broker 捕获的协议流程报文构成; 当前方向存在种子报文时,
    每帧按 ``probability.selection_weights`` 选择下一段种子帧或委托基础
    策略, 采用种子帧时按基础策略配置的变异方案修改报文. 每轮开始时按其余
    权重分量对序列做结构变异; 缺少对应方向种子时交给基础单帧策略处理.
    """

    def __init__(
        self,
        base: PolicySource,
        sequence: SeedSequence,
        probability: SeedSequenceProbability = SeedSequenceProbability(),
        sequence_loader: Callable[[], SeedSequence] | None = None,
        automaton: TraceAutomaton | None = None,
    ) -> None:
        if not sequence and sequence_loader is None:
            raise ValueError("种子序列不能为空")
        self._base = base
        self._sequence = sequence
        self._probability = probability
        self._sequence_loader = sequence_loader
        self.editor = SeedSequenceEditor(automaton, base.seed, 0)
        self.automaton = self.editor.automaton
        self._seed = base.seed
        self._cursor = 0
        self._round_counter = Counter()
        self._novel_frames: SeedFrames = ()

    @property
    def _round(self) -> int:
        """当前轮次编号; 首次调用 start_round 前与首次调用时均为 0."""
        return max(self._round_counter.value - 1, 0)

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
        self.automaton.reset_state()
        self._round_counter()
        self._base.start_round()
        self._seed = self._base.seed
        self.editor.reset(self._seed, self._round)
        self._sequence = self._mutate_sequence(self._sequence)

    def _mutate_sequence(self, sequence: SeedSequence) -> SeedSequence:
        return self.editor.edit(
            sequence,
            self._probability,
            self._base.mutations,
        )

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
        source = direction.split("->", 1)[0]
        choice = sample_weighted(
            normalize_weights(self._probability.selection_weights),
            self.editor.rng.random(),
        )
        seed_frame = self._next_seed(source) if choice == 0 else None
        if seed_frame is None:
            return self._base.event_for(direction, index, frame)
        mutated, field = self._mutate(seed_frame.frame)
        if mutated == frame:
            return None
        patch = Patch(
            offset=0,
            delete=len(frame),
            insert=mutated,
            operation="seed",
            field=field,
        )
        return LinkDecision("corrupt", patches=(patch,))

    def observe(
        self,
        direction: str,
        index: int,
        frame: bytes,
        records: tuple,
    ) -> None:
        self._base.observe(direction, index, frame, records)

    def on_feedback(self, feedback: SemanticFeedback) -> None:
        self.automaton.advance(feedback.to_trace_event())
        self._base.on_feedback(feedback)

    def on_round_outcome(self, is_changed: bool) -> None:
        """把每轮离线结果转交基础策略."""
        self._base.on_round_outcome(is_changed)

    def on_block_coverage(self, update: CoverageUpdate) -> None:
        """把一轮基本块与迁移覆盖转交基础策略."""
        self._base.on_block_coverage(update)

    def to_json(self) -> dict:
        base_json = self._base.to_json()
        return {
            "mode": "seed_sequence",
            "seed": self._seed,
            "round": self._round,
            "weights": {
                "delegate": self._probability.delegate,
                "seed": self._probability.seed,
                "unchanged": self._probability.unchanged,
                "duplicate": self._probability.duplicate,
                "delete": self._probability.delete,
                "swap": self._probability.swap,
                "truncate": self._probability.truncate,
                "repeat": self._probability.repeat,
                "insert": self._probability.insert,
                "reorder": self._probability.reorder,
                "combine": self._probability.combine,
                "joint": self._probability.joint,
            },
            "frames": len(self._sequence),
            "automaton": self.automaton.to_json(),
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

    def _mutate(self, frame: bytes) -> MutationResult:
        mutations = self._base.mutations
        if not mutations:
            return bytes(frame), None
        request: MutationRequest = mutations[
            self.editor.rng.randrange(len(mutations))
        ]
        patch = request.mutate(frame, self.editor.rng)
        if patch is None:
            return bytes(frame), None
        return (
            frame[: patch.offset]
            + patch.insert
            + frame[patch.offset + patch.delete :],
            patch.field,
        )


__all__ = ["SeedSequencePolicy", "SeedSequenceProbability", "SequenceMutation"]
