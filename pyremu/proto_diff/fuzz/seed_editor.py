# SPDX-LICENSE-IDENTIFIER: MIT
"""种子序列的结构变异与多帧同步字段修改."""

from __future__ import annotations

from pyremu.proto_diff.fuzz.automaton import TraceAutomaton
from pyremu.proto_diff.fuzz.mutation import MutationRequests
from pyremu.proto_diff.fuzz.seed_sequence import (
    MAX_SEED_BYTES,
    MAX_SEED_FRAMES,
    SeedFrame,
    SeedSequence,
    SeedSequenceProbability,
    SequenceMutation,
)
from pyremu.proto_diff.ops import apply_patches
from pyremu.utils.math import (
    normalize_weights,
    sample_geometric,
    sample_weighted,
)
from pyremu.utils.rand import seeded_rng


class SeedSequenceEditor:
    """按概率对种子序列施加结构变异, 并按状态机边优先级选择位置."""

    def __init__(
        self,
        automaton: TraceAutomaton | None = None,
        seed: int = 0,
        round_index: int = 0,
    ) -> None:
        self.automaton = automaton or TraceAutomaton()
        self.seed = seed
        self.round_index = round_index
        self.rng = seeded_rng(seed, round_index, "sequence-mutation")
        self._basic_handlers = {
            SequenceMutation.DUPLICATE: self._duplicate,
            SequenceMutation.DELETE: self._delete,
            SequenceMutation.SWAP: self._swap,
            SequenceMutation.TRUNCATE: self._truncate,
            SequenceMutation.REPEAT: self._repeat,
            SequenceMutation.INSERT: self._insert,
            SequenceMutation.REORDER: self._reorder,
        }

    def reset(self, seed: int, round_index: int) -> None:
        self.seed = seed
        self.round_index = round_index
        self.rng = seeded_rng(
            seed,
            round_index,
            "sequence-mutation",
        )

    def edit(
        self,
        sequence: SeedSequence,
        probability: SeedSequenceProbability,
        mutations: MutationRequests = (),
    ) -> SeedSequence:
        """对序列施加本轮结构变异; 没有变化时返回原序列."""
        frames = list(sequence.frames)
        if len(frames) < 2:
            return sequence
        choice = sample_weighted(
            normalize_weights(probability.weights),
            self.rng.random(),
        )
        if choice is None:
            return sequence
        mutation = SequenceMutation(choice)
        if mutation is SequenceMutation.NONE:
            return sequence
        mutated = self._apply_mutation(frames, mutation, mutations)
        if mutated == frames:
            return sequence
        return SeedSequence(tuple(mutated))

    def _apply_mutation(
        self,
        frames: list[SeedFrame],
        mutation: SequenceMutation,
        mutations: MutationRequests,
    ) -> list[SeedFrame]:
        if mutation is SequenceMutation.JOINT:
            return self._mutate_joint(frames, mutations)
        if mutation is not SequenceMutation.COMBINE:
            return self._apply_basic(frames, mutation)
        result = list(frames)
        basics = (
            SequenceMutation.DUPLICATE,
            SequenceMutation.DELETE,
            SequenceMutation.SWAP,
            SequenceMutation.TRUNCATE,
            SequenceMutation.REPEAT,
            SequenceMutation.INSERT,
            SequenceMutation.REORDER,
        )
        for _ in range(2):
            operation = basics[self.rng.randrange(len(basics))]
            result = self._apply_basic(result, operation)
        return result

    def _apply_basic(
        self,
        frames: list[SeedFrame],
        mutation: SequenceMutation,
    ) -> list[SeedFrame]:
        handler = self._basic_handlers.get(mutation)
        if handler is None:
            return list(frames)
        return handler(frames)

    def _duplicate(self, frames: list[SeedFrame]) -> list[SeedFrame]:
        result = list(frames)
        if len(result) >= MAX_SEED_FRAMES:
            return result
        total = sum(len(item.frame) for item in result)
        index = self._choose_position(len(result))
        frame = result[index]
        max_copies = min(
            MAX_SEED_FRAMES - len(result),
            (MAX_SEED_BYTES - total) // max(len(frame.frame), 1),
        )
        copies = min(sample_geometric(self.rng.random()), max_copies)
        if copies > 0:
            result[index + 1 : index + 1] = [frame] * copies
        return result

    def _delete(self, frames: list[SeedFrame]) -> list[SeedFrame]:
        result = list(frames)
        if len(result) > 1:
            del result[self._choose_position(len(result))]
        return result

    def _swap(self, frames: list[SeedFrame]) -> list[SeedFrame]:
        result = list(frames)
        if len(result) > 1:
            index = self._choose_position(len(result) - 1)
            result[index], result[index + 1] = (
                result[index + 1],
                result[index],
            )
        return result

    def _truncate(self, frames: list[SeedFrame]) -> list[SeedFrame]:
        result = list(frames)
        if len(result) > 1:
            cut = 1 + self._choose_position(len(result) - 1)
            result = result[:cut]
        return result

    def _repeat(self, frames: list[SeedFrame]) -> list[SeedFrame]:
        result = list(frames)
        total = sum(len(item.frame) for item in result)
        if len(result) < 2 or total <= 0:
            return result
        prefix = result[: 1 + self._choose_position(len(result))]
        max_copies = min(
            MAX_SEED_FRAMES // len(result) - 1,
            (MAX_SEED_BYTES - total) // max(total, 1),
        )
        copies = min(sample_geometric(self.rng.random()), max_copies)
        if copies > 0:
            result = prefix * copies + result
        return result

    def _insert(self, frames: list[SeedFrame]) -> list[SeedFrame]:
        result = list(frames)
        if len(result) >= MAX_SEED_FRAMES or not result:
            return result
        total = sum(len(item.frame) for item in result)
        donor = result[self._choose_position(len(result))]
        if total + len(donor.frame) > MAX_SEED_BYTES:
            return result
        position = self.rng.randrange(len(result) + 1)
        result.insert(position, donor)
        return result

    def _reorder(self, frames: list[SeedFrame]) -> list[SeedFrame]:
        result = list(frames)
        if len(result) < 2:
            return result
        source = self._choose_position(len(result))
        frame = result.pop(source)
        destination = self.rng.randrange(len(result) + 1)
        if destination == source:
            destination = (destination + 1) % (len(result) + 1)
        result.insert(destination, frame)
        return result

    def _mutate_joint(
        self,
        frames: list[SeedFrame],
        mutations: MutationRequests,
    ) -> list[SeedFrame]:
        if not mutations or len(frames) < 2:
            return list(frames)
        request = mutations[self.rng.randrange(len(mutations))]
        eligible: list[int] = []
        for index, item in enumerate(frames):
            try:
                span = request.resolve_span(item.frame)
            except ValueError:
                return list(frames)
            if span is not None:
                eligible.append(index)
        if len(eligible) < 2:
            return list(frames)
        count = self.rng.randint(2, min(len(eligible), 4))
        selected = self.rng.sample(eligible, count)
        updated = list(frames)
        changed = False
        for index in selected:
            frame_rng = seeded_rng(
                self.seed,
                self.round_index,
                "joint",
                request.field_span_label,
            )
            patches = request.mutate_all(frames[index].frame, frame_rng)
            if not patches:
                continue
            mutated = apply_patches(frames[index].frame, patches)
            if mutated == frames[index].frame:
                continue
            updated[index] = SeedFrame(frames[index].direction, mutated)
            changed = True
        return updated if changed else list(frames)

    def _choose_position(self, count: int) -> int:
        if count <= 1:
            return 0
        edges = self.automaton.unvisited_edges or self.automaton.edges
        if edges:
            weights = [self.automaton.priority(edge) for edge in edges]
            choice = sample_weighted(weights, self.rng.random())
            if choice is not None:
                edge = edges[choice]
                return self.automaton.edges.index(edge) % count
        return self.rng.randrange(count)


__all__ = ["SeedSequenceEditor"]
