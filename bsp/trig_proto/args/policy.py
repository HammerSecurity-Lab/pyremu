# SPDX-LICENSE-IDENTIFIER: MIT
"""链路故障与模糊测试策略的命令行构造."""

from __future__ import annotations

import argparse
from dataclasses import replace

from pyremu.basic_types import StrValues
from pyremu.proto_diff.fuzz.corpus import CoverageCorpus
from pyremu.proto_diff.fuzz.fields import (
    protocol_fields,
    TARGET_PROTOCOLS,
)
from pyremu.proto_diff.fuzz.mutation import (
    MutationRequest,
    MutationRequests,
    MutationStrategy,
    validate_target_mutations,
)
from pyremu.proto_diff.fuzz.policy import (
    AdaptivePolicy,
    GuidedPolicy,
    LayerMutationPolicy,
    LayerPlugin,
    LinkPolicy,
    PolicySource,
    RandomWalkPolicy,
    SeedSequencePolicy,
    SeedSequenceProbability,
    SequencePolicy,
)
from pyremu.proto_diff.fuzz.policy.layers import LayerPlugins
from pyremu.proto_diff.fuzz.seed_sequence import SeedSequence

_ENDPOINT_MUTATION_PROTOCOLS: dict[str, StrValues] = {
    "hci": ("hci", "l2cap"),
    "ieee802154": ("ieee802154",),
}

# 以太网各端点协议默认参与变异的协议层; 覆盖端到端路径上的全部首部字段.
_ETH_PROTOCOL_LAYERS: dict[str, StrValues] = {
    "eth": ("eth",),
    "ipv4": ("eth", "ipv4", "icmp"),
    "ipv6": ("eth", "ipv6", "udp", "icmpv6"),
    "tcp": ("eth", "ipv4", "tcp"),
    "udp": ("eth", "ipv4", "udp"),
}


def build_policy(args: argparse.Namespace) -> PolicySource | None:
    """按命令行给出的概率构造链路策略; 全部为零时返回 None."""
    loss = 0.0 if args.reliable_dependencies else args.loss
    reorder = 0.0 if args.reliable_dependencies else args.reorder
    duplicate = 0.0 if args.reliable_dependencies else args.duplicate
    replay = 0.0 if args.reliable_dependencies else args.replay
    is_active = args.seed_from_corpus or any(
        value > 0.0
        for value in (
            loss,
            args.corrupt,
            args.delay,
            reorder,
            duplicate,
            replay,
        )
    )
    if not is_active:
        return None
    mutations = ()
    if args.corrupt > 0.0:
        mutations = _build_mutations(args)
    policy = LinkPolicy(
        seed=args.policy_seed,
        loss=loss,
        delay=args.delay,
        delay_ms=tuple(args.delay_ms),
        reorder=reorder,
        duplicate=duplicate,
        replay=replay,
        corrupt=args.corrupt,
        pass_weight=args.pass_weight,
        mutations=mutations,
        replay_window=args.sequence_window,
    )
    base_policy: PolicySource
    if args.fuzz_time > 0 and args.policy_mode in ("static", "walk"):
        walk_window = args.policy_window if args.policy_mode == "walk" else 0
        walk_step = args.policy_step if args.policy_mode == "walk" else 0.0
        base_policy = GuidedPolicy(
            policy,
            walk_window=walk_window,
            walk_step=walk_step,
        )
    elif args.policy_mode == "adaptive":
        if not mutations:
            raise ValueError("adaptive 模式需要 corrupt 权重与变异字段")
        arms = tuple(
            replace(policy, mutations=(request,)) for request in mutations
        )
        base_policy = AdaptivePolicy(arms)
    elif args.policy_mode == "layered":
        if not mutations:
            raise ValueError("layered 模式需要 corrupt 权重与变异字段")
        base_policy = LayerMutationPolicy(
            policy,
            _build_layer_plugins(args),
            skip_weight=args.mutation_skip_weight,
            is_phase_mutation=not bool(args.mutation_field),
        )
    elif args.policy_mode == "walk":
        base_policy = RandomWalkPolicy(
            base=policy,
            window=args.policy_window,
            step=args.policy_step,
        )
    else:
        base_policy = policy
    if args.seed_from_corpus:
        base_policy = _wrap_seed_policy(base_policy, args)
    if args.sequence_replay > 0.0 or args.sequence_burst > 0.0:
        return SequencePolicy(
            base_policy,
            replay_probability=args.sequence_replay,
            burst_probability=args.sequence_burst,
            window=args.sequence_window,
        )
    return base_policy


def _build_layer_plugins(
    args: argparse.Namespace,
) -> LayerPlugins:
    target = args.target_protocol
    if args.mutation_field:
        groups: dict[str, list[MutationRequest]] = {}
        for request in _build_mutations(args):
            protocol = request.field.partition(".")[0]
            groups.setdefault(protocol, []).append(request)
        return tuple(
            LayerPlugin(
                name,
                protocol_fields(name),
                tuple(groups[name]),
            )
            for name in sorted(groups)
        )
    protocols = (target,) if target is not None else TARGET_PROTOCOLS
    strategy = MutationStrategy(args.mutation_strategy)
    plugins = []
    for protocol in protocols:
        fields = protocol_fields(protocol)
        mutations = tuple(MutationRequest(field, strategy) for field in fields)
        plugins.append(LayerPlugin(protocol, fields, mutations))
    if target is None:
        raw = MutationRequest("frame.raw", MutationStrategy.LENGTH_MISMATCH)
        plugins.append(LayerPlugin("frame", ("frame.raw",), (raw,)))
    return tuple(plugins)


def _wrap_seed_policy(
    base_policy: PolicySource,
    args: argparse.Namespace,
) -> SeedSequencePolicy:
    def load_sequence() -> SeedSequence:
        corpus = CoverageCorpus.open(args.corpus_dir / CoverageCorpus.FILENAME)
        entry = corpus.select(args.policy_seed)
        if entry is None or not entry.sequence:
            return SeedSequence()
        return SeedSequence(entry.sequence)

    initial = load_sequence()
    if not initial and args.rounds <= 1:
        raise ValueError("语料中没有可用的协议流程种子序列")
    probability = SeedSequenceProbability(
        delegate=1.0 - args.seed_probability,
        seed=args.seed_probability,
        duplicate=args.sequence_duplicate,
        delete=args.sequence_delete,
        swap=args.sequence_swap,
        truncate=args.sequence_truncate,
        repeat=args.sequence_repeat,
        insert=args.sequence_insert,
        reorder=args.sequence_reorder,
        combine=args.sequence_combine,
        joint=args.sequence_joint,
    )
    return SeedSequencePolicy(
        base_policy,
        initial,
        probability=probability,
        sequence_loader=load_sequence,
    )


def _build_mutations(
    args: argparse.Namespace,
) -> MutationRequests:
    """按字段列表构造变异请求; ``start..end`` 表示跨字段区间."""
    target = args.target_protocol
    protocol = args.protocol
    if args.mutation_field:
        entries = args.mutation_field
    elif target is not None:
        entries = list(protocol_fields(target))
    elif protocol in _ENDPOINT_MUTATION_PROTOCOLS:
        entries = [
            field
            for name in _ENDPOINT_MUTATION_PROTOCOLS[protocol]
            for field in protocol_fields(name)
        ]
        entries.append("frame.raw:length_mismatch")
    elif protocol in _ETH_PROTOCOL_LAYERS:
        entries = ["frame.header"]
        for layer in _ETH_PROTOCOL_LAYERS[protocol]:
            entries.extend(protocol_fields(layer))
        entries.append("frame.raw:length_mismatch")
    else:
        entries = [
            "frame.header",
            "frame.raw:length_mismatch",
        ]
    default_strategy = MutationStrategy(args.mutation_strategy)
    requests = [
        MutationRequest.from_spec(spec, default_strategy)
        for entry in entries
        for spec in entry.replace(",", " ").split()
    ]
    if not requests:
        raise ValueError("变异字段列表为空")
    if target is not None:
        validate_target_mutations(requests, target)
    return tuple(requests)
