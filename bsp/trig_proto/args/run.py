# SPDX-LICENSE-IDENTIFIER: MIT
"""test-proto 命令行参数解析与运行配置构造."""

from __future__ import annotations

import argparse
from pathlib import Path

from bsp.trig_proto.args.endpoint import get_image_builder
from bsp.trig_proto.args.policy import build_policy
from bsp.trig_proto.config import (
    default_chunk_size,
    EndpointAddressing,
    parse_ipv4_arg,
    parse_mac_arg,
    parse_netmask_arg,
)
from bsp.trig_proto.consts import (
    DEFAULT_BYTES,
    DEFAULT_CORPUS_DIR,
    DEFAULT_IDLE_TIMEOUT_S,
    DEFAULT_NETMASK,
    DEFAULT_READY_TIMEOUT_S,
    DEFAULT_REORDER_WINDOW,
    DEFAULT_RX_IP,
    DEFAULT_RX_MAC,
    DEFAULT_SEMANTIC_TIMEOUT_S,
    DEFAULT_TX_IP,
    DEFAULT_TX_MAC,
    PROTOCOLS,
    RUN_OUTPUT_DIR,
    SUPPORTED_OS,
)
from bsp.trig_proto.deploy import Deployment
from bsp.trig_proto.types import (
    EndpointImage,
    FuzzConfig,
    RunConfig,
    RunPaths,
    TimeoutConfig,
    TransportConfig,
)
from pyremu.proto_diff.fuzz.fields import TARGET_PROTOCOLS
from pyremu.proto_diff.fuzz.mutation import MutationStrategy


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
    _add_sequence_args(parser)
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
    _add_trace_verify_args(parser)
    _add_endpoint_args(parser, "tx", "发送端")
    _add_endpoint_args(parser, "rx", "接收端")
    return parser


def _add_sequence_args(parser: argparse.ArgumentParser) -> None:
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
    for name in (
        "duplicate",
        "delete",
        "swap",
        "truncate",
        "repeat",
        "insert",
        "reorder",
        "combine",
        "joint",
    ):
        parser.add_argument(
            f"--sequence-{name}",
            type=float,
            default=0.1,
            help=f"种子序列 {name} 结构变异的权重",
        )


def _add_trace_verify_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--coverage",
        action="store_true",
        help="采集端点基本块轨迹与内核覆盖率",
    )
    parser.add_argument(
        "--verify-seed",
        type=Path,
        default=None,
        help="按种子文件中的报文序列重放并验证结果",
    )
    parser.add_argument(
        "--verify-repeats",
        type=int,
        default=1,
        help="复现种子时重复运行的次数",
    )
    parser.add_argument(
        "--reference-log",
        type=Path,
        default=None,
        help="参考事件日志; 给出时比较协议语义轨迹差异",
    )


def _add_endpoint_args(
    parser: argparse.ArgumentParser,
    prefix: str,
    label: str,
) -> None:
    parser.add_argument(
        f"--{prefix}-os",
        choices=SUPPORTED_OS,
        default="linux",
    )
    parser.add_argument(
        f"--{prefix}-firmware",
        type=Path,
        default=None,
        help=f"{label}固件",
    )
    parser.add_argument(
        f"--{prefix}-kernel",
        type=Path,
        default=None,
        help=f"{label}内核或引导二进制",
    )
    parser.add_argument(f"--{prefix}-initrd", type=Path)
    parser.add_argument(
        f"--{prefix}-payload",
        type=Path,
        help=f"{label}通用装载器使用的载荷 ELF",
    )
    parser.add_argument(
        f"--{prefix}-ram-mb",
        type=int,
        default=None,
        help=f"{label}主存容量, 单位 MiB",
    )
    parser.add_argument(
        f"--{prefix}-disk",
        type=Path,
        default=None,
        help=f"{label}根磁盘镜像",
    )
    parser.add_argument(
        f"--{prefix}-loader",
        type=Path,
        default=None,
        help=f"{label}装载器 ELF",
    )


def _endpoint_image(
    args: argparse.Namespace,
    role: str,
    protocol: str,
    chunk_size: int,
) -> EndpointImage:
    if role == "tx":
        os_name = args.tx_os
        firmware_path = args.tx_firmware
        kernel_path = args.tx_kernel
        initrd_path = args.tx_initrd
        disk_image_path = args.tx_disk
        loader_path = args.tx_loader
        payload_path = args.tx_payload
        ram_mb = args.tx_ram_mb
    else:
        os_name = args.rx_os
        firmware_path = args.rx_firmware
        kernel_path = args.rx_kernel
        initrd_path = args.rx_initrd
        disk_image_path = args.rx_disk
        loader_path = args.rx_loader
        payload_path = args.rx_payload
        ram_mb = args.rx_ram_mb
    builder = get_image_builder(os_name)
    builder.firmware_path = firmware_path or builder.firmware_path
    builder.kernel_path = kernel_path or builder.kernel_path
    if builder.initrd_path is not None:
        builder.initrd_path = initrd_path or builder.initrd_path
    if builder.disk_image_path is not None:
        builder.disk_image_path = disk_image_path or builder.disk_image_path
    if builder.loader_path is not None:
        builder.loader_path = loader_path or builder.loader_path
    if payload_path is not None:
        builder.payload_path = payload_path
    elif initrd_path is None:
        builder.payload_path = builder.default_payload_path(
            role,
            protocol,
            args.bytes,
            chunk_size,
        )
    if ram_mb is not None:
        builder.set_ram_size(ram_mb << 20)
    return builder.build()


def _config_from_args(args: argparse.Namespace) -> RunConfig:
    chunk_size = (
        args.chunk_size
        if args.chunk_size is not None
        else default_chunk_size(args.protocol)
    )
    sender = _endpoint_image(args, "tx", args.protocol, chunk_size)
    receiver = _endpoint_image(args, "rx", args.protocol, chunk_size)
    invalid = [
        name
        for name, value, minimum in (
            ("rounds", args.rounds, 1),
            ("reorder-window", args.reorder_window, 1),
            ("fuzz-time", args.fuzz_time, 0),
            ("verify-repeats", args.verify_repeats, 1),
        )
        if value < minimum
    ]
    if invalid:
        raise ValueError(f"以下参数取值非法: {', '.join(invalid)}")
    paths = RunPaths(
        output=args.output,
        snapshot_dir=args.snapshot_dir,
        corpus_dir=args.corpus_dir,
    )
    transport = TransportConfig(
        payload_bytes=args.bytes,
        capture=args.capture,
        protocol=args.protocol,
        chunk_size=chunk_size,
        mode=args.transport,
        addressing=EndpointAddressing(
            tx_mac=args.tx_mac,
            rx_mac=args.rx_mac,
            tx_ip=args.tx_ip,
            rx_ip=args.rx_ip,
            netmask=args.netmask,
        ),
        policy=build_policy(args),
        schedule=args.schedule,
        reorder_window=args.reorder_window,
    )
    timeouts = TimeoutConfig(
        timeout_s=args.timeout,
        ready_timeout_s=args.ready_timeout,
        idle_timeout_s=args.idle_timeout,
        semantic_timeout_s=args.semantic_timeout,
    )
    fuzz = FuzzConfig(
        rounds=args.rounds,
        fuzz_time_s=args.fuzz_time,
        target_protocol=args.target_protocol,
        is_reliable_dependencies=args.reliable_dependencies,
        is_coverage_enabled=args.coverage,
        verify_seed=args.verify_seed,
        verify_repeats=args.verify_repeats,
        reference_log=args.reference_log,
    )
    return RunConfig(
        deployment=Deployment(sender, receiver),
        paths=paths,
        transport=transport,
        timeouts=timeouts,
        fuzz=fuzz,
        is_verbose=args.verbose,
        is_snapshot_only=args.prepare_snapshots,
    )
