# SPDX-LICENSE-IDENTIFIER: MIT
"""test-proto 命令行参数解析、运行配置与策略构造."""

from __future__ import annotations

import argparse
from dataclasses import replace
from pathlib import Path

from bsp.trig_proto.config import (
    default_chunk_size,
    EndpointAddressing,
    parse_ipv4_arg,
    parse_mac,
    parse_mac_arg,
    parse_netmask_arg,
    protocol_endpoints,
)
from bsp.trig_proto.consts import (
    DEFAULT_BOOTARGS,
    DEFAULT_BYTES,
    DEFAULT_CORPUS_DIR,
    DEFAULT_FIRMWARE,
    DEFAULT_IDLE_TIMEOUT_S,
    DEFAULT_KERNEL,
    DEFAULT_NETMASK,
    DEFAULT_RAM_MB,
    DEFAULT_READY_TIMEOUT_S,
    DEFAULT_REORDER_WINDOW,
    DEFAULT_RX_IP,
    DEFAULT_RX_MAC,
    DEFAULT_SEED_DIR,
    DEFAULT_SEMANTIC_TIMEOUT_S,
    DEFAULT_TX_IP,
    DEFAULT_TX_MAC,
    LOADER_INITRD,
    OUTPUT_DIR,
    PROTOCOLS,
    RUN_OUTPUT_DIR,
)
from bsp.trig_proto.deploy import Deployment
from bsp.trig_proto.types import EndpointImage, EndpointLaunch, RunConfig
from pyremu.proto_diff.fuzz.corpus import CoverageCorpus
from pyremu.proto_diff.fuzz.fields import (
    protocol_fields,
    TARGET_PROTOCOLS,
)
from pyremu.proto_diff.fuzz.mutation import (
    MutationRequest,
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
    SequencePolicy,
)
from pyremu.proto_diff.fuzz.seed_sequence import SeedSequence

_ENDPOINT_MUTATION_PROTOCOLS: dict[str, tuple[str, ...]] = {
    "hci": ("hci", "l2cap"),
    "ieee802154": ("ieee802154",),
}

# 以太网各端点协议默认参与变异的协议层; 覆盖端到端路径上的全部首部字段.
_ETH_PROTOCOL_LAYERS: dict[str, tuple[str, ...]] = {
    "eth": ("eth",),
    "ipv4": ("eth", "ipv4", "icmp"),
    "ipv6": ("eth", "ipv6", "udp", "icmpv6"),
    "tcp": ("eth", "ipv4", "tcp"),
    "udp": ("eth", "ipv4", "udp"),
}


def build_run_config(argv: list[str] | None = None) -> RunConfig:
    """按命令行参数构造一次测试的配置."""
    return _config_from_args(_build_parser().parse_args(argv))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="协议栈端到端传输测试")
    parser.add_argument("--bytes", type=int, default=DEFAULT_BYTES)
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=None,
        help="单次读写或收发的分块字节数",
    )
    parser.add_argument("--output", type=Path, default=RUN_OUTPUT_DIR)
    parser.add_argument(
        "--corpus-dir",
        type=Path,
        default=DEFAULT_CORPUS_DIR,
        help="覆盖率语料保存目录",
    )
    parser.add_argument(
        "--seed-dir",
        type=Path,
        default=DEFAULT_SEED_DIR,
        help="内容变化与崩溃轮次导出的种子目录",
    )
    parser.add_argument(
        "--prepare-snapshots",
        action="store_true",
        help="只准备两个端点的启动快照, 不启动 Broker 与传输测试",
    )
    parser.add_argument("--protocol", choices=PROTOCOLS, default="tcp")
    parser.add_argument(
        "--rounds",
        type=int,
        default=1,
        help="同一载荷连续运行的轮数, 自适应策略跨轮保留权重",
    )
    parser.add_argument(
        "--fuzz-time",
        type=float,
        default=0.0,
        help="限时模糊测试总时长, 以秒计; 取 0 表示关闭",
    )
    parser.add_argument(
        "--target-protocol",
        choices=TARGET_PROTOCOLS,
        default=None,
        help="只变异该协议的字段, 依赖协议不参与字段变异",
    )
    parser.add_argument(
        "--reliable-dependencies",
        action="store_true",
        help="关闭链路层丢包、乱序与重复, 使依赖协议保持可靠",
    )
    parser.add_argument(
        "--tx-mac",
        type=parse_mac_arg,
        default=DEFAULT_TX_MAC,
        help="发送端 MAC 地址",
    )
    parser.add_argument(
        "--rx-mac",
        type=parse_mac_arg,
        default=DEFAULT_RX_MAC,
        help="接收端 MAC 地址",
    )
    parser.add_argument(
        "--tx-ip",
        type=parse_ipv4_arg,
        default=DEFAULT_TX_IP,
        help="发送端 IPv4 地址",
    )
    parser.add_argument(
        "--rx-ip",
        type=parse_ipv4_arg,
        default=DEFAULT_RX_IP,
        help="接收端 IPv4 地址",
    )
    parser.add_argument(
        "--netmask",
        type=parse_netmask_arg,
        default=DEFAULT_NETMASK,
        help="IPv4 子网掩码",
    )
    parser.add_argument(
        "--capture",
        choices=("meta", "event", "full"),
        default="meta",
    )
    parser.add_argument("--schedule", type=Path)
    parser.add_argument(
        "--pass",
        dest="pass_weight",
        type=float,
        default=1.0,
    )
    parser.add_argument("--loss", type=float, default=0.0)
    parser.add_argument("--corrupt", type=float, default=0.0)
    parser.add_argument("--delay", type=float, default=0.0)
    parser.add_argument(
        "--delay-ms",
        type=int,
        nargs=2,
        default=(0, 0),
        metavar=("LOW", "HIGH"),
    )
    parser.add_argument("--reorder", type=float, default=0.0)
    parser.add_argument("--duplicate", type=float, default=0.0)
    parser.add_argument("--replay", type=float, default=0.0)
    parser.add_argument(
        "--reorder-window",
        type=int,
        default=DEFAULT_REORDER_WINDOW,
        help="乱序策略每个方向最多积压的帧数",
    )
    parser.add_argument("--policy-seed", type=int, default=1)
    parser.add_argument(
        "--policy-mode",
        choices=("static", "walk", "adaptive", "layered"),
        default="static",
    )
    parser.add_argument("--policy-window", type=int, default=256)
    parser.add_argument("--policy-step", type=float, default=2.0)
    parser.add_argument(
        "--mutation-skip-weight",
        type=float,
        default=1.0,
        help="协议层选择时保持原报文的权重",
    )
    parser.add_argument(
        "--sequence-replay",
        type=float,
        default=0.0,
        help="重放同方向历史帧的概率",
    )
    parser.add_argument(
        "--sequence-burst",
        type=float,
        default=0.0,
        help="开始连续故障突发的概率",
    )
    parser.add_argument(
        "--sequence-window",
        type=int,
        default=8,
        help="可重放历史帧的最大数量",
    )
    parser.add_argument(
        "--seed-from-corpus",
        action="store_true",
        help="从语料目录选取协议流程种子序列进行报文替换与变异",
    )
    parser.add_argument(
        "--seed-probability",
        type=float,
        default=1.0,
        help="使用种子序列报文替代当前帧的概率",
    )
    parser.add_argument(
        "--mutation-field",
        action="append",
        default=None,
        help="变异字段; 可用 start..end 选取跨字段区间, 逗号分隔多个候选",
    )
    parser.add_argument(
        "--mutation-strategy",
        choices=[strategy.value for strategy in MutationStrategy],
        default=MutationStrategy.DEPENDENT.value,
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        help="整个测试从会话创建起的连续运行上限, 以秒计",
    )
    parser.add_argument(
        "--ready-timeout",
        type=float,
        default=DEFAULT_READY_TIMEOUT_S,
        help="端点打印就绪标记的时间上限, 以秒计",
    )
    parser.add_argument(
        "--idle-timeout",
        type=float,
        default=DEFAULT_IDLE_TIMEOUT_S,
        help="端点就绪后无 Broker 帧活动的时间上限, 取 0 关闭",
    )
    parser.add_argument(
        "--semantic-timeout",
        type=float,
        default=DEFAULT_SEMANTIC_TIMEOUT_S,
        help="语义模型等待应答的时间上限, 取 0 关闭",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="输出启动信息与完整结果摘要",
    )
    parser.add_argument(
        "--transport",
        choices=("shared", "socket"),
        default="shared",
    )
    parser.add_argument(
        "--snapshot-dir",
        type=Path,
        default=None,
        help="端点启动快照缓存目录",
    )
    _add_endpoint_args(parser, "tx", "发送端")
    _add_endpoint_args(parser, "rx", "接收端")
    return parser


def _add_endpoint_args(
    parser: argparse.ArgumentParser,
    prefix: str,
    label: str,
) -> None:
    parser.add_argument(f"--{prefix}-os", default="linux")
    parser.add_argument(
        f"--{prefix}-firmware",
        type=Path,
        default=DEFAULT_FIRMWARE,
        help=f"{label}固件",
    )
    parser.add_argument(
        f"--{prefix}-kernel",
        type=Path,
        default=DEFAULT_KERNEL,
        help=f"{label}内核",
    )
    parser.add_argument(f"--{prefix}-initrd", type=Path)
    parser.add_argument(
        f"--{prefix}-payload",
        type=Path,
        help=f"{label}通用装载器使用的载荷 ELF",
    )
    parser.add_argument(f"--{prefix}-ram-mb", type=int, default=DEFAULT_RAM_MB)


def _default_initrd(
    prefix: str,
    protocol: str,
    total_bytes: int,
    chunk_size: int,
) -> Path:
    """给出端点启动快照阶段使用的通用装载器 initramfs 路径."""
    del prefix, protocol, total_bytes, chunk_size
    return LOADER_INITRD


def _default_payload(
    prefix: str,
    protocol: str,
    total_bytes: int,
    chunk_size: int,
) -> Path:
    """给出端点载荷 ELF 的默认路径."""
    return OUTPUT_DIR / f"init-{prefix}-{total_bytes}-{chunk_size}-{protocol}"


def _config_from_args(args: argparse.Namespace) -> RunConfig:
    chunk_size = (
        args.chunk_size
        if args.chunk_size is not None
        else default_chunk_size(args.protocol)
    )
    tx_payload = args.tx_payload
    if tx_payload is None and args.tx_initrd is None:
        tx_payload = _default_payload(
            "tx", args.protocol, args.bytes, chunk_size
        )
    rx_payload = args.rx_payload
    if rx_payload is None and args.rx_initrd is None:
        rx_payload = _default_payload(
            "rx", args.protocol, args.bytes, chunk_size
        )
    sender = EndpointImage(
        os=args.tx_os,
        firmware=args.tx_firmware,
        kernel=args.tx_kernel,
        initrd=args.tx_initrd
        or _default_initrd("tx", args.protocol, args.bytes, chunk_size),
        ram_mb=args.tx_ram_mb,
        payload=tx_payload,
    )
    receiver = EndpointImage(
        os=args.rx_os,
        firmware=args.rx_firmware,
        kernel=args.rx_kernel,
        initrd=args.rx_initrd
        or _default_initrd("rx", args.protocol, args.bytes, chunk_size),
        ram_mb=args.rx_ram_mb,
        payload=rx_payload,
    )
    if args.rounds <= 0 or args.reorder_window <= 0 or args.fuzz_time < 0:
        raise ValueError("rounds, reorder-window, fuzz-time必须为正整数")
    return RunConfig(
        deployment=Deployment(sender, receiver),
        output=args.output,
        is_snapshot_only=args.prepare_snapshots,
        corpus_dir=args.corpus_dir,
        seed_dir=args.seed_dir,
        rounds=args.rounds,
        fuzz_time_s=args.fuzz_time,
        target_protocol=args.target_protocol,
        is_reliable_dependencies=args.reliable_dependencies,
        bytes=args.bytes,
        capture=args.capture,
        timeout_s=args.timeout,
        ready_timeout_s=args.ready_timeout,
        idle_timeout_s=args.idle_timeout,
        semantic_timeout_s=args.semantic_timeout,
        reorder_window=args.reorder_window,
        schedule=args.schedule,
        transport=args.transport,
        protocol=args.protocol,
        is_verbose=args.verbose,
        chunk_size=chunk_size,
        snapshot_dir=args.snapshot_dir,
        addressing=EndpointAddressing(
            tx_mac=args.tx_mac,
            rx_mac=args.rx_mac,
            tx_ip=args.tx_ip,
            rx_ip=args.rx_ip,
            netmask=args.netmask,
        ),
        policy=_build_policy(args),
    )


def _build_policy(args: argparse.Namespace) -> PolicySource | None:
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
) -> tuple[LayerPlugin, ...]:
    target = args.target_protocol
    if args.mutation_field:
        groups: dict[str, list[MutationRequest]] = {}
        for request in _build_mutations(args):
            protocol = request.field.partition(".")[0]
            groups.setdefault(protocol, []).append(request)
        plugins: list[LayerPlugin] = []
        for protocol in sorted(groups):
            fields = protocol_fields(protocol)
            plugins.append(
                LayerPlugin(
                    protocol=protocol,
                    fields=fields,
                    mutations=tuple(groups[protocol]),
                )
            )
        return tuple(plugins)
    protocols = (target,) if target is not None else TARGET_PROTOCOLS
    default_strategy = MutationStrategy(args.mutation_strategy)
    plugins = []
    for protocol in protocols:
        fields = protocol_fields(protocol)
        requests = tuple(
            MutationRequest(field=field, strategy=default_strategy)
            for field in fields
        )
        plugins.append(
            LayerPlugin(
                protocol=protocol,
                fields=fields,
                mutations=requests,
            )
        )
    return tuple(plugins)


def _wrap_seed_policy(
    base_policy: PolicySource,
    args: argparse.Namespace,
) -> SeedSequencePolicy:
    def load_sequence() -> SeedSequence:
        corpus = CoverageCorpus(args.corpus_dir / "corpus.json")
        entry = corpus.select(args.policy_seed)
        if entry is None or not entry.sequence:
            return SeedSequence()
        return SeedSequence(entry.sequence)

    initial = load_sequence()
    if not initial and args.rounds <= 1:
        raise ValueError("语料中没有可用的协议流程种子序列")
    return SeedSequencePolicy(
        base_policy,
        initial,
        probability=args.seed_probability,
        sequence_loader=load_sequence,
    )


def _build_mutations(
    args: argparse.Namespace,
) -> tuple[MutationRequest, ...]:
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



def _build_launch_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="boot one network endpoint")
    parser.add_argument("--role", choices=("tx", "rx"), default="tx")
    parser.add_argument("--protocol", choices=PROTOCOLS, default="tcp")
    parser.add_argument("--firmware", type=Path, default=DEFAULT_FIRMWARE)
    parser.add_argument("--kernel", type=Path, default=DEFAULT_KERNEL)
    parser.add_argument("--initrd", type=Path, required=True)
    parser.add_argument("--ram-mb", type=int, default=DEFAULT_RAM_MB)
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--link", type=Path, default=None)
    parser.add_argument("--bootargs", default=DEFAULT_BOOTARGS)
    parser.add_argument("--mac", default=None, help="覆盖端点 MAC 地址")
    parser.add_argument(
        "--result-image",
        type=Path,
        default=None,
        help="端点写入载荷结果的块设备镜像",
    )
    parser.add_argument(
        "--snapshot-dir",
        type=Path,
        default=None,
        help="端点启动快照缓存目录",
    )
    parser.add_argument(
        "--trace-output",
        type=Path,
        default=None,
        help="基本块执行轨迹导出路径",
    )
    return parser


def parse_launch_args(
    argv: list[str] | None = None,
) -> tuple[EndpointLaunch, Path | None]:
    """解析启动单个端点的命令行参数."""
    args = _build_launch_parser().parse_args(argv)
    endpoint = next(
        item
        for item in protocol_endpoints(args.protocol)
        if item.role == args.role
    )
    if args.mac is not None:
        endpoint = replace(endpoint, mac=parse_mac(args.mac))
    image = EndpointImage(
        os="linux",
        firmware=args.firmware,
        kernel=args.kernel,
        initrd=args.initrd,
        ram_mb=args.ram_mb,
        bootargs=args.bootargs,
    )
    launch = EndpointLaunch(
        image,
        endpoint,
        timeout_s=args.timeout,
        protocol=args.protocol,
        result_image=args.result_image,
        snapshot_dir=args.snapshot_dir,
        trace_path=args.trace_output,
    )
    return launch, args.link


__all__ = ["build_run_config", "parse_launch_args"]

