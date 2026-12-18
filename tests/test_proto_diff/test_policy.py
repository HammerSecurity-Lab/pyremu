"""种子驱动的链路策略与动作执行."""

from __future__ import annotations

from pyremu.proto_diff.frame_link import (
    FrameLink,
    FrameLinkConfig,
    FrameSchedule,
)
from pyremu.proto_diff.frame_link.semantics import (
    FeedbackKind,
    SemanticFeedback,
)
from pyremu.proto_diff.fuzz.automaton import TraceAutomaton
from pyremu.proto_diff.fuzz.fields import protocol_fields
from pyremu.proto_diff.fuzz.mutation import (
    MutationRequest,
    MutationStrategy,
)
from pyremu.proto_diff.fuzz.policy import (
    AdaptivePolicy,
    FeedbackPolicy,
    GuidedPolicy,
    LayerMutationPolicy,
    LayerPlugin,
    LinkPolicy,
    RandomWalkPolicy,
    SeedSequencePolicy,
    SequencePolicy,
)
from pyremu.proto_diff.fuzz.seed_sequence import SeedFrame, SeedSequence
from pyremu.proto_diff.protocols import ble, eth, ieee802154
from tests.test_proto_diff.helpers import tcp_frame, TCP_SYN


def _frame() -> bytes:
    eth_hdr = bytes(12) + b"\x08\x00"
    ip = (
        b"\x45\x00"
        + (40).to_bytes(2, "big")
        + b"\x00\x00\x00\x00"
        + b"\x40\x06\x00\x00"
        + bytes([10, 0, 0, 1])
        + bytes([10, 0, 0, 2])
    )
    tcp = (
        (1234).to_bytes(2, "big")
        + (80).to_bytes(2, "big")
        + bytes(8)
        + b"\x50\x12"
        + (1024).to_bytes(2, "big")
        + bytes(6)
    )
    return eth_hdr + ip + tcp


def _link(policy: LinkPolicy) -> FrameLink:
    return FrameLink(
        FrameLinkConfig(
            schedule=FrameSchedule(events={}, policy=policy),
            frame_parser=eth.default_frame_parser(),
            names=("tx", "rx"),
        )
    )


def test_loss_policy_drops_frame() -> None:
    link = _link(LinkPolicy(seed=1, loss=1.0))

    records = link.receive("tx", _frame(), now_ms=0)

    assert [record.action for record in records] == ["drop"]


def test_delay_policy_sets_delay() -> None:
    link = _link(LinkPolicy(seed=1, delay=1.0, delay_ms=(5, 5)))

    records = link.receive("tx", _frame(), now_ms=0)

    assert records[0].action == "delay"
    assert records[0].delay_ms == 5
    assert records[0].released_ms == 6


def test_corrupt_policy_applies_field_patch() -> None:
    policy = LinkPolicy(
        seed=1,
        corrupt=1.0,
        mutations=(MutationRequest("ipv4.ttl", MutationStrategy.SET, 1),),
    )
    link = _link(policy)

    records = link.receive("tx", _frame(), now_ms=0)

    assert records[0].action == "corrupt"
    assert records[0].patches[0].offset == 22
    assert records[0].output is not None


def test_duplicate_policy_schedules_extra_copy() -> None:
    link = _link(LinkPolicy(seed=1, duplicate=1.0))

    records = link.receive("tx", _frame(), now_ms=0)
    delivered = link.advance(10)

    assert [record.action for record in records] == ["duplicate", "duplicate"]
    assert len(delivered) == 2


def test_policy_weights_are_normalized() -> None:
    """多个非零概率按权重归一化, 不会被先判定的动作独占."""
    policy = LinkPolicy(
        seed=11,
        loss=7,
        corrupt=13,
        mutations=(MutationRequest("ipv4.ttl", MutationStrategy.SET, 1),),
    )
    link = _link(policy)
    actions = [
        link.receive("tx", _frame(), now_ms=0)[0].action for _ in range(200)
    ]
    assert set(actions) == {"drop", "corrupt"}
    drop_ratio = actions.count("drop") / len(actions)
    assert 0.25 < drop_ratio < 0.45


def test_policy_includes_pass_weight() -> None:
    """pass 与故障动作共享同一归一化分布."""
    policy = LinkPolicy(
        seed=11,
        pass_weight=58,
        loss=7,
        corrupt=13,
        mutations=(MutationRequest("ipv4.ttl", MutationStrategy.SET, 1),),
    )
    link = _link(policy)
    actions = [
        link.receive("tx", _frame(), now_ms=0)[0].action for _ in range(200)
    ]
    assert set(actions) == {"pass", "drop", "corrupt"}
    pass_ratio = actions.count("pass") / len(actions)
    assert 0.65 < pass_ratio < 0.85


def test_same_seed_reproduces_decisions() -> None:
    policy = LinkPolicy(seed=7, loss=0.5, delay=0.5, delay_ms=(1, 4))
    first = _link(policy)
    second = _link(policy)
    frame = _frame()

    for index in range(1, 20):
        left = first.receive("tx", frame, now_ms=0)
        right = second.receive("tx", frame, now_ms=0)
        assert [item.action for item in left] == [item.action for item in right]


def test_schedule_loads_policy() -> None:
    policy = LinkPolicy(seed=5, loss=0.25)
    schedule = FrameSchedule.from_dict(
        {"version": 1, "events": [], "policy": policy.to_json()}
    )

    assert schedule.policy == policy


def test_policy_json_round_trip() -> None:
    policy = LinkPolicy(
        seed=3,
        loss=0.1,
        delay=0.2,
        delay_ms=(1, 9),
        reorder=0.3,
        duplicate=0.4,
        corrupt=0.5,
        mutations=(
            MutationRequest("tcp.flags"),
            MutationRequest(
                "ipv4.ttl",
                MutationStrategy.INVERT,
                end_field="tcp.flags",
            ),
        ),
    )

    restored = LinkPolicy.from_json(policy.to_json())

    assert restored == policy


def test_random_walk_is_reproducible_and_changes_per_window() -> None:
    """随机游走按窗口确定性演进, 权重不为负且跨窗口变化."""
    base = LinkPolicy(
        seed=3,
        pass_weight=58,
        loss=7,
        corrupt=11,
        delay=13,
        reorder=14,
        duplicate=13,
        delay_ms=(1, 5),
    )
    first = RandomWalkPolicy(base=base, window=4, step=5)
    second = RandomWalkPolicy(base=base, window=4, step=5)
    frame = _frame()
    for index in range(1, 21):
        left = first.current_weights("tx", index)
        right = second.current_weights("tx", index)
        assert left == right
        assert all(weight >= 0.0 for weight in left)
        assert first.event_for("tx", index, frame) == second.event_for(
            "tx", index, frame
        )
    assert first.current_weights("tx", 1) != first.current_weights("tx", 9)


def test_length_mismatch_mutation_produces_corrupt() -> None:
    """长度不匹配作为 corrupt 的一种变异结果."""
    link = _link(
        LinkPolicy(
            seed=1,
            corrupt=1.0,
            mutations=(
                MutationRequest(
                    "frame.raw",
                    MutationStrategy.LENGTH_MISMATCH,
                ),
            ),
        )
    )
    frame = _frame()
    records = link.receive("tx", frame, now_ms=0)
    assert records[0].action == "corrupt"
    assert records[0].patches[0].operation == "length_mismatch"
    delivered = link.advance(10)
    assert len(delivered) == 1
    assert len(delivered[0][1]) != len(frame)


def test_feedback_policy_switches_seed_on_repeated_signature() -> None:
    policy = FeedbackPolicy(
        (
            LinkPolicy(seed=1, loss=1.0),
            LinkPolicy(seed=2, pass_weight=1.0),
        ),
        switch_after=2,
    )
    feedback = SemanticFeedback(
        protocol="tcp",
        kind=FeedbackKind.VALID_RESPONSE,
        direction="b->a",
        rule="tcp.syn",
    )
    frame = _frame()
    assert policy.event_for("tx", 1, frame) is not None
    policy.on_feedback(feedback)
    policy.on_feedback(feedback)
    assert policy.current_index == 0
    policy.on_feedback(feedback)
    assert policy.current_index == 1
    assert policy.event_for("tx", 1, frame) is None


def test_adaptive_policy_rewards_novel_feedback_arm() -> None:
    arms = (
        LinkPolicy(
            seed=1,
            pass_weight=0.0,
            corrupt=1.0,
            mutations=(MutationRequest("tcp.flags", MutationStrategy.INVERT),),
        ),
        LinkPolicy(
            seed=1,
            pass_weight=0.0,
            corrupt=1.0,
            mutations=(MutationRequest("ipv4.ttl", MutationStrategy.INVERT),),
        ),
    )
    policy = AdaptivePolicy(arms)
    frame = _frame()
    decision = policy.event_for("tx->rx", 1, frame)
    assert decision is not None
    assert decision.patches
    assert sum(policy.rewards) == 0
    assert isinstance(policy.automaton, TraceAutomaton)

    feedback = SemanticFeedback(
        protocol="tcp",
        kind=FeedbackKind.INVALID_RESPONSE,
        direction="rx->tx",
        rule="tcp.syn-ack",
        request_direction="tx->rx",
        request_frame=1,
        fields=(("ack_delta", 1),),
    )
    policy.on_feedback(feedback)
    assert sum(policy.rewards) == 1
    assert len(policy.automaton.edges) == 1
    edge = policy.automaton.edges[0]
    assert policy.automaton.priority(edge) == 1.0

    policy.start_round()
    policy.on_feedback(feedback)
    assert sum(policy.rewards) == 1
    assert policy.automaton.visits(edge) == 1
    assert policy.automaton.priority(edge) == 0.5


def test_adaptive_policy_merges_trace_across_rounds() -> None:
    policy = AdaptivePolicy(
        (
            LinkPolicy(
                seed=1,
                pass_weight=0.0,
                corrupt=1.0,
                mutations=(
                    MutationRequest("tcp.flags", MutationStrategy.INVERT),
                ),
            ),
        )
    )
    frame = _frame()
    feedback = SemanticFeedback(
        protocol="tcp",
        kind=FeedbackKind.VALID_RESPONSE,
        direction="rx->tx",
        rule="tcp.syn",
        request_direction="tx->rx",
        request_frame=1,
    )
    policy.event_for("tx->rx", 1, frame)
    policy.on_feedback(feedback)
    policy.start_round()
    policy.event_for("tx->rx", 1, frame)
    policy.on_feedback(feedback)
    assert len(policy.automaton.edges) == 1
    assert policy.automaton.visits(policy.automaton.edges[0]) == 1


def test_sequence_policy_replays_previous_frame() -> None:
    policy = SequencePolicy(
        LinkPolicy(seed=1, pass_weight=1.0),
        replay_probability=1.0,
    )
    link = FrameLink(
        FrameLinkConfig(
            schedule=FrameSchedule(events={}, policy=policy),
            frame_parser=eth.default_frame_parser(),
            names=("tx", "rx"),
        )
    )
    first = tcp_frame(1, 0, TCP_SYN)
    second = tcp_frame(2, 0, TCP_SYN)
    first_records = link.receive("tx", first, now_ms=0)
    second_records = link.receive("tx", second, now_ms=1)
    assert [record.action for record in first_records] == ["pass"]
    assert [record.action for record in second_records] == ["pass", "replay"]
    assert second_records[1].replay is not None
    assert second_records[1].replay.frame == 1


def test_sequence_policy_bursts_same_action() -> None:
    policy = SequencePolicy(
        LinkPolicy(seed=1, pass_weight=1.0),
        burst_probability=1.0,
    )
    first = policy.event_for("tx->rx", 1, _frame())
    second = policy.event_for("tx->rx", 2, _frame())
    assert first is not None
    assert second is not None
    assert first.action == second.action


def test_target_protocol_fields_cover_payload_and_ble() -> None:
    assert ble.default_frame_parser() is not None
    assert ieee802154.default_frame_parser() is not None
    tcp_fields = protocol_fields("tcp")
    assert "tcp.flags" in tcp_fields
    assert "tcp.payload" in tcp_fields
    assert all(field.startswith("tcp.") for field in tcp_fields)
    hci_fields = protocol_fields("hci")
    assert "hci.handle" in hci_fields
    l2cap_fields = protocol_fields("l2cap")
    assert "l2cap.signaling_code" in l2cap_fields
    ieee_fields = protocol_fields("ieee802154")
    assert "ieee802154.payload" in ieee_fields


def test_guided_policy_mutates_new_sample_frames() -> None:
    """新发现的样本加入后, 优先以其报文替代当前帧并施加变异."""
    template = LinkPolicy(
        seed=1,
        pass_weight=1000.0,
        corrupt=0.001,
        mutations=(MutationRequest("tcp.flags", MutationStrategy.INVERT),),
    )
    policy = GuidedPolicy(template)
    sample = SeedFrame("tx", tcp_frame(10, 0, TCP_SYN))
    policy.add_sequence(SeedSequence((sample,)))
    policy.start_round()
    live = tcp_frame(30, 0, TCP_SYN)
    decision = policy.event_for("tx->rx", 1, live)
    assert decision is not None
    assert decision.action == "corrupt"
    assert decision.patches[0].operation == "seed"
    assert decision.patches[0].delete == len(live)
    assert decision.patches[0].insert != sample.frame


def test_seed_sequence_policy_prefers_newly_added_frames() -> None:
    base = LinkPolicy(
        seed=1,
        pass_weight=0.0,
        corrupt=1.0,
        mutations=(MutationRequest("tcp.flags", MutationStrategy.INVERT),),
    )
    old = SeedFrame("tx", tcp_frame(10, 0, TCP_SYN))
    new = SeedFrame("tx", tcp_frame(20, 0, TCP_SYN))
    policy = SeedSequencePolicy(
        base,
        SeedSequence((old,)),
        probability=1.0,
    )
    policy.add_sequence(SeedSequence((new,)))
    assert policy.sequence.frames[0] == new
    assert policy.to_json()["sequence_frames"] == 2
    policy.add_sequence(SeedSequence((new,)))
    assert len(policy.sequence) == 2


def test_seed_sequence_policy_follows_guided_arm_and_direction() -> None:
    """种子序列包装后, 每轮随候选方案与方向切换选择不同的变异."""
    template = LinkPolicy(
        seed=1,
        pass_weight=0.0,
        corrupt=1.0,
        mutations=(
            MutationRequest("tcp.flags", MutationStrategy.INVERT),
            MutationRequest("ipv4.ttl", MutationStrategy.SET, 1),
        ),
    )
    guided = GuidedPolicy(template)
    policy = SeedSequencePolicy(
        guided,
        SeedSequence((SeedFrame("tx", tcp_frame(10, 0, TCP_SYN)),)),
        probability=1.0,
    )
    live = tcp_frame(30, 0, TCP_SYN)
    policy.start_round()
    first = policy.event_for("tx", 1, live)
    policy.on_round_outcome(False)
    policy.start_round()
    second = policy.event_for("tx", 1, live)
    assert guided.current_arm == 1
    assert first is not None
    assert second is not None
    assert first.patches[0].insert != second.patches[0].insert


def test_seed_sequence_policy_replaces_live_frame_with_seed() -> None:
    seed_one = tcp_frame(10, 0, TCP_SYN)
    seed_two = tcp_frame(20, 0, TCP_SYN)
    policy = SeedSequencePolicy(
        LinkPolicy(
            seed=3,
            pass_weight=1.0,
            mutations=(MutationRequest("tcp.flags", MutationStrategy.INVERT),),
        ),
        SeedSequence(
            (
                SeedFrame("tx", seed_one),
                SeedFrame("tx", seed_two),
            )
        ),
        probability=1.0,
    )
    live = tcp_frame(30, 0, TCP_SYN)
    link = FrameLink(
        FrameLinkConfig(
            schedule=FrameSchedule(events={}, policy=policy),
            frame_parser=eth.default_frame_parser(),
            names=("tx", "rx"),
        )
    )
    first = link.receive("tx", live, now_ms=0)
    assert first[0].action == "corrupt"
    assert first[0].patches[0].operation == "seed"
    assert first[0].output is not None
    assert first[0].output["transport"]["tcp"]["flags"] == (TCP_SYN ^ 0xFF)
    second = link.receive("tx", live, now_ms=1)
    assert second[0].action == "corrupt"
    assert second[0].output is not None
    assert second[0].output["transport"]["tcp"]["seq"] == 20


def test_layer_plugin_recognizes_only_present_protocols() -> None:
    frame = _frame()
    eth_plugin = LayerPlugin(
        "eth",
        protocol_fields("eth"),
        (MutationRequest("eth.dst", MutationStrategy.INVERT),),
    )
    udp_plugin = LayerPlugin(
        "udp",
        protocol_fields("udp"),
        (MutationRequest("udp.length", MutationStrategy.INVERT),),
    )
    assert eth_plugin.matches(frame)
    assert not udp_plugin.matches(frame)


def test_layer_mutation_policy_selects_detected_layer() -> None:
    base = LinkPolicy(
        seed=1,
        pass_weight=0.0,
        corrupt=1.0,
        mutations=(MutationRequest("eth.dst", MutationStrategy.INVERT),),
    )
    tcp_plugin = LayerPlugin(
        "tcp",
        protocol_fields("tcp"),
        (MutationRequest("tcp.flags", MutationStrategy.INVERT),),
    )
    policy = LayerMutationPolicy(
        base,
        (tcp_plugin,),
        skip_weight=0.0,
    )
    frame = _frame()
    decision = policy.event_for("tx->rx", 1, frame)
    assert decision is not None
    assert decision.action == "corrupt"
    assert decision.patches
    assert decision.patches[0].offset == 47

    feedback = SemanticFeedback(
        protocol="tcp",
        kind=FeedbackKind.INVALID_RESPONSE,
        direction="rx->tx",
        rule="tcp.syn-ack",
        request_direction="tx->rx",
        request_frame=1,
    )
    policy.on_feedback(feedback)
    assert policy.rewards == (1,)
    assert policy.weights == (2.0,)


def test_layer_mutation_policy_skips_when_layer_absent() -> None:
    base = LinkPolicy(
        seed=1,
        pass_weight=0.0,
        corrupt=1.0,
        mutations=(MutationRequest("eth.dst", MutationStrategy.INVERT),),
    )
    udp_plugin = LayerPlugin(
        "udp",
        protocol_fields("udp"),
        (MutationRequest("udp.length", MutationStrategy.INVERT),),
    )
    policy = LayerMutationPolicy(
        base,
        (udp_plugin,),
        skip_weight=0.0,
    )
    assert policy.event_for("tx->rx", 1, _frame()) is None


def test_replay_weight_replays_previous_delivered_frame() -> None:
    """重放权重按已投递历史选择来源帧并与当前帧一并投递."""
    policy = LinkPolicy(seed=1, replay=1.0)
    link = _link(policy)
    first = tcp_frame(1, 0, TCP_SYN)
    second = tcp_frame(2, 0, TCP_SYN)

    first_records = link.receive("tx", first, now_ms=0)
    assert link.advance(1) == [("rx", first)]
    second_records = link.receive("tx", second, now_ms=1)

    assert [record.action for record in first_records] == ["pass"]
    assert [record.action for record in second_records] == ["pass", "replay"]
    assert second_records[1].replay is not None
    assert second_records[1].replay.frame == 1
    deliveries = link.advance(10)
    assert [frame for _destination, frame in deliveries] == [second, first]


def test_reorder_policy_swaps_buffered_frames() -> None:
    """乱序权重先积压同方向帧, 再交换顺序一并投递."""
    policy = LinkPolicy(seed=1, reorder=1.0, delay_ms=(5, 5))
    link = _link(policy)
    first = tcp_frame(1, 0, TCP_SYN)
    second = tcp_frame(2, 0, TCP_SYN)
    third = tcp_frame(3, 0, TCP_SYN)

    assert link.receive("tx", first, now_ms=0) == ()
    assert link.receive("tx", second, now_ms=1) == ()
    assert link.receive("tx", third, now_ms=2) == ()

    deliveries = link.advance(6)
    records = link.take_records()
    assert [record.action for record in records] == ["reorder"] * 3
    assert [record.frame for record in records] == [1, 2, 3]
    assert [frame for _destination, frame in deliveries] == [
        third,
        second,
        first,
    ]


def test_reorder_single_frame_falls_back_to_pass() -> None:
    """批次不足两帧时不构成乱序, 按普通投递结算."""
    policy = LinkPolicy(seed=1, reorder=1.0, delay_ms=(5, 5))
    link = _link(policy)
    frame = tcp_frame(1, 0, TCP_SYN)

    assert link.receive("tx", frame, now_ms=0) == ()
    assert link.advance(1) == []
    assert link.advance(6) == [("rx", frame)]
    records = link.take_records()
    assert [record.action for record in records] == ["pass"]


def test_guided_policy_forces_selected_mutation_per_round() -> None:
    """即使 corrupt 权重很低, 每轮也至少应用一次当前候选方案."""
    template = LinkPolicy(
        seed=1,
        pass_weight=1000.0,
        corrupt=0.001,
        mutations=(
            MutationRequest("tcp.flags", MutationStrategy.INVERT),
            MutationRequest("ipv4.ttl", MutationStrategy.SET, 1),
        ),
    )
    policy = GuidedPolicy(template)
    policy.start_round()
    first = policy.event_for("tx->rx", 1, _frame())
    assert first is not None
    assert first.action == "corrupt"
    assert first.patches[0].offset == 47
    policy.on_round_outcome(False)
    policy.start_round()
    second = policy.event_for("tx->rx", 1, _frame())
    assert second is not None
    assert second.action == "corrupt"
    assert second.patches[0].offset == 22


def test_guided_policy_keeps_arm_on_change_and_rotates() -> None:
    template = LinkPolicy(
        seed=1,
        pass_weight=0.0,
        corrupt=1.0,
        mutations=(
            MutationRequest("tcp.flags", MutationStrategy.INVERT),
            MutationRequest("ipv4.ttl", MutationStrategy.SET, 1),
        ),
    )
    policy = GuidedPolicy(template)
    policy.start_round()
    decision = policy.event_for("tx->rx", 1, _frame())
    assert decision is not None
    assert decision.patches[0].offset == 47
    assert policy.current_arm == 0

    policy.on_round_outcome(True)
    assert policy.current_arm == 0
    assert policy.current_direction == 1

    policy.on_round_outcome(False)
    assert policy.current_arm == 1
    assert policy.current_direction == 2
    policy.start_round()
    decision = policy.event_for("tx->rx", 1, _frame())
    assert decision is not None
    assert decision.patches[0].offset == 22

    policy.on_round_outcome(False)
    assert policy.current_arm == 0
    assert policy.current_direction == 3


def test_guided_policy_keeps_arm_on_new_feedback() -> None:
    """新的语义反馈签名使当前方案保持, 重复签名仍按无变化切换."""
    template = LinkPolicy(
        seed=1,
        pass_weight=0.0,
        corrupt=1.0,
        mutations=(
            MutationRequest("tcp.flags", MutationStrategy.INVERT),
            MutationRequest("ipv4.ttl", MutationStrategy.SET, 1),
        ),
    )
    policy = GuidedPolicy(template)
    feedback = SemanticFeedback(
        protocol="tcp",
        kind=FeedbackKind.INVALID_RESPONSE,
        direction="rx->tx",
        rule="tcp.syn-ack",
        request_direction="tx->rx",
        request_frame=1,
    )
    policy.start_round()
    policy.on_feedback(feedback)
    policy.on_round_outcome(False)
    assert policy.current_arm == 0
    assert policy.current_direction == 1

    policy.start_round()
    policy.on_feedback(feedback)
    policy.on_round_outcome(False)
    assert policy.current_arm == 1
    assert policy.current_direction == 2


def test_guided_policy_treats_new_block_coverage_as_progress() -> None:
    policy = GuidedPolicy(
        LinkPolicy(
            seed=1,
            corrupt=1.0,
            mutations=(
                MutationRequest("ipv4.ttl", MutationStrategy.INVERT),
                MutationRequest("tcp.flags", MutationStrategy.INVERT),
            ),
        )
    )
    policy.start_round()
    assert policy.current_arm == 0
    policy.on_block_coverage(frozenset({"block:0x0000000000001000"}))
    policy.on_round_outcome(is_changed=False)
    assert policy.current_arm == 0
    assert policy.current_direction == 1
    policy.start_round()
    policy.on_block_coverage(frozenset({"block:0x0000000000001000"}))
    policy.on_round_outcome(is_changed=False)
    assert policy.current_arm == 1
    assert policy.current_direction == 2
