# SPDX-LICENSE-IDENTIFIER: MIT
"""种子序列结构变异与状态机驱动的选择用例."""

from __future__ import annotations

import pytest

from pyremu.proto_diff.fuzz.automaton import START_STATE, TraceAutomaton
from pyremu.proto_diff.fuzz.mutation import (
    MutationRequest,
    MutationStrategy,
)
from pyremu.proto_diff.fuzz.policy import LinkPolicy, SeedSequencePolicy
from pyremu.proto_diff.fuzz.seed_editor import SeedSequenceEditor
from pyremu.proto_diff.fuzz.seed_sequence import (
    SeedFrame,
    SeedSequence,
    SeedSequenceProbability,
)
from pyremu.proto_diff.semantics import (
    FeedbackKind,
    SemanticFeedback,
)
from pyremu.proto_diff.types import TraceEvent


def _sequence(count: int = 4) -> SeedSequence:
    return SeedSequence(
        tuple(
            SeedFrame("tx", bytes((index + 1, index + 2, index + 3)))
            for index in range(count)
        )
    )


def _probability(name: str) -> SeedSequenceProbability:
    return SeedSequenceProbability(
        unchanged=0.0,
        **{name: 1.0},
    )


@pytest.mark.parametrize(
    "name",
    (
        "duplicate",
        "delete",
        "swap",
        "truncate",
        "repeat",
        "insert",
        "reorder",
        "combine",
    ),
)
def test_seed_editor_applies_each_structure_mutation(name: str) -> None:
    sequence = _sequence()
    probability = _probability(name)
    first = SeedSequenceEditor(seed=7).edit(sequence, probability)
    second = SeedSequenceEditor(seed=7).edit(sequence, probability)
    assert first == second
    assert first != sequence
    if name == "delete":
        assert len(first) == len(sequence) - 1
    elif name == "duplicate":
        assert len(first) > len(sequence)
    elif name == "swap":
        assert len(first) == len(sequence)
    elif name == "truncate":
        assert len(first) < len(sequence)
    elif name == "repeat":
        assert len(first) > len(sequence)
    elif name == "insert":
        assert len(first) == len(sequence) + 1
    elif name == "reorder":
        assert sorted(item.frame for item in first.frames) == sorted(
            item.frame for item in sequence.frames
        )


def test_seed_editor_jointly_mutates_field_across_frames() -> None:
    sequence = SeedSequence(
        tuple(SeedFrame("tx", bytes((index, 0x10, 0x20))) for index in range(4))
    )
    request = MutationRequest("frame.raw", MutationStrategy.INVERT)
    probability = _probability("joint")
    edited = SeedSequenceEditor(seed=5).edit(
        sequence,
        probability,
        (request,),
    )
    changed = [
        (old, new)
        for old, new in zip(sequence.frames, edited.frames)
        if old != new
    ]
    assert len(changed) >= 2
    for old, new in changed:
        expected = bytes(value ^ 0xFF for value in old.frame)
        assert new.frame == expected


def test_seed_editor_uses_automaton_unvisited_edge_for_position() -> None:
    sequence = _sequence()
    probability = _probability("delete")
    first = TraceAutomaton()
    first.extend(
        START_STATE,
        TraceEvent("tx->rx", "tcp", "syn"),
    )
    edited = SeedSequenceEditor(first, seed=3).edit(sequence, probability)
    assert edited.frames == sequence.frames[1:]

    second = TraceAutomaton()
    first_event = TraceEvent("tx->rx", "tcp", "syn")
    second.extend(START_STATE, first_event)
    second.extend(START_STATE, first_event)
    second.extend(
        START_STATE,
        TraceEvent("tx->rx", "tcp", "ack"),
    )
    edited = SeedSequenceEditor(second, seed=3).edit(sequence, probability)
    assert edited.frames == (
        sequence.frames[0],
        sequence.frames[2],
        sequence.frames[3],
    )


def test_seed_sequence_policy_tracks_feedback_and_persists_automaton() -> None:
    policy = SeedSequencePolicy(
        LinkPolicy(seed=1, mutations=()),
        _sequence(),
        _probability("delete"),
    )
    feedback = SemanticFeedback(
        protocol="tcp",
        kind=FeedbackKind.VALID_RESPONSE,
        direction="rx->tx",
        rule="tcp.syn",
    )
    policy.on_feedback(feedback)
    assert len(policy.automaton.edges) == 1
    assert policy.automaton.state != START_STATE
    data = policy.to_json()
    assert len(data["automaton"]["edges"]) == 1
    policy.start_round()
    assert policy.automaton.state == START_STATE
    assert policy.sequence.frames == _sequence().frames[1:]
