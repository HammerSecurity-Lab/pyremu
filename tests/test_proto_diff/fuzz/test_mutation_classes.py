# SPDX-LICENSE-IDENTIFIER: MIT
"""依赖保持变异与受控畸形变异的分类用例."""

from __future__ import annotations

import random

from pyremu.proto_diff.fuzz.mutation import (
    MutationRequest,
    MutationStrategy,
)
from pyremu.proto_diff.fuzz.outcome import parse_outcome, ParseOutcome
from pyremu.proto_diff.fuzz.policy.layers import LayerPlugin
from pyremu.proto_diff.ops import apply_patches
from pyremu.proto_diff.protocols.eth import default_frame_parser
from pyremu.proto_diff.protocols.tcp.consts import TCP_FLAG_SYN
from pyremu.proto_diff.protocols.tcp.frames import tcp_frame


def test_dependency_preserving_classification() -> None:
    assert MutationStrategy.DEPENDENT.is_dependency_preserving
    for strategy in (
        MutationStrategy.INVERT,
        MutationStrategy.FLIP_BIT,
        MutationStrategy.LENGTH_MISMATCH,
    ):
        assert not strategy.is_dependency_preserving


def test_dependent_mutation_keeps_frame_integrity() -> None:
    frame = tcp_frame(1, 0, TCP_FLAG_SYN)
    request = MutationRequest("tcp.seq", MutationStrategy.DEPENDENT)
    patch = request.mutate(frame, random.Random(3))
    assert patch is not None
    mutated = apply_patches(frame, (patch,))
    meta = default_frame_parser().parse(mutated)
    outcome = parse_outcome(meta)
    assert outcome is not None
    assert outcome.status == "ok"
    assert outcome.integrity_errors == ()


def test_malformed_mutation_keeps_checksum_error() -> None:
    frame = tcp_frame(1, 0, TCP_FLAG_SYN)
    request = MutationRequest("tcp.checksum", MutationStrategy.INVERT)
    patch = request.mutate(frame, random.Random(3))
    assert patch is not None
    mutated = apply_patches(frame, (patch,))
    outcome = parse_outcome(default_frame_parser().parse(mutated))
    assert outcome is not None
    assert "tcp.checksum" in outcome.integrity_errors


def test_layer_plugin_penalizes_legal_mutation_with_integrity_error() -> None:
    plugin = LayerPlugin(
        "tcp",
        ("tcp.flags",),
        (
            MutationRequest("tcp.flags", MutationStrategy.DEPENDENT),
            MutationRequest("tcp.flags", MutationStrategy.INVERT),
        ),
    )
    baseline = parse_outcome({"status": "ok"})
    failure = ParseOutcome("ok", 20, ("tcp.checksum",))
    plugin.note_parse_outcome(0, failure, baseline)
    plugin.note_parse_outcome(1, failure, baseline)
    assert plugin.rejects == (1, 0)
    assert plugin.weights[0] < 1.0
    assert plugin.weights[1] > 1.0
