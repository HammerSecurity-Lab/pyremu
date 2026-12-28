# SPDX-LICENSE-IDENTIFIER: MIT
"""种子序列重放策略的用例."""

from __future__ import annotations

from bsp.trig_proto.replay import SequenceReplayPolicy
from pyremu.proto_diff.fuzz.seed_sequence import SeedFrame, SeedSequence


def test_replay_replaces_frames_in_source_order() -> None:
    sequence = SeedSequence(
        frames=(
            SeedFrame("tx", b"mutated-tx"),
            SeedFrame("rx", b"mutated-rx"),
        )
    )
    policy = SequenceReplayPolicy(sequence)
    policy.start_round()
    decision = policy.event_for("tx->rx", 1, b"original-tx")
    assert decision is not None
    assert decision.action == "corrupt"
    patch = decision.patches[0]
    assert patch.offset == 0
    assert patch.delete == len(b"original-tx")
    assert patch.insert == b"mutated-tx"
    # 与保存帧相同的输入无需替换.
    assert policy.event_for("rx->tx", 1, b"mutated-rx") is None
    # 超出保存序列后放行.
    assert policy.event_for("tx->rx", 2, b"another") is None


def test_replay_resets_cursor_on_start_round() -> None:
    sequence = SeedSequence(frames=(SeedFrame("tx", b"saved"),))
    policy = SequenceReplayPolicy(sequence)
    policy.start_round()
    assert policy.event_for("tx->rx", 1, b"original") is not None
    policy.start_round()
    decision = policy.event_for("tx->rx", 1, b"original")
    assert decision is not None and decision.patches[0].insert == b"saved"
