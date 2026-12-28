# SPDX-LICENSE-IDENTIFIER: MIT
"""协议栈传输测试的配置与结果类型."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from bsp.trig_proto.config import (
    endpoint_platform_params,
    EndpointAddressing,
    EndpointConfig,
)
from bsp.trig_proto.consts import (
    DEFAULT_IDLE_TIMEOUT_S,
    DEFAULT_READY_TIMEOUT_S,
    DEFAULT_REORDER_WINDOW,
    DEFAULT_SEMANTIC_TIMEOUT_S,
    ROLES,
    TRACE_DIR,
)
from bsp.trig_proto.symbol_ranges import (
    network_symbol_offsets,
    parse_offset_ranges,
)
from pyremu.basic_types import AddrRange, AddrRangeSet, StrValues
from pyremu.platform import PlatformParams
from pyremu.proto_diff.event_log import MutationRecords
from pyremu.proto_diff.fuzz.policy import PolicySource
from pyremu.proto_diff.fuzz.seed_sequence import SeedSequence
from pyremu.trace.archive import BlockTraceArchive, TraceFormatError
from pyremu.trace.coverage import CoverageReport, CoverageUpdate

CoveragePair = tuple["BlockCoverage", dict[str, "KernelCoverage"]]
CoverageReports = tuple[CoverageReport, ...]

if TYPE_CHECKING:
    from bsp.trig_proto.deploy import Deployment


@dataclass(frozen=True, slots=True)
class CrashInfo:
    """一次控制台崩溃摘要."""

    is_crash: bool
    marker: str
    call_trace: StrValues
    epc: str
    comm: str

    def to_json(self) -> dict:
        return {
            "is_crash": self.is_crash,
            "marker": self.marker,
            "call_trace": list(self.call_trace),
            "epc": self.epc,
            "comm": self.comm,
        }


@dataclass(frozen=True, slots=True)
class EndpointImage:
    """一个端点的引导映像与参数."""

    os: str
    firmware_path: Path
    kernel_path: Path
    # 通用装载器读取并执行的载荷 ELF; 取 None 时直接引导 initramfs.
    payload_path: Path | None = None
    # 根磁盘镜像与注入其中的端点装载器 ELF.
    disk_image_path: Path | None = None
    loader_path: Path | None = None
    # 含符号表的内核 ELF, 用于提取网络协议栈地址区间.
    symbols_path: Path | None = None
    initrd_path: Path | None = None
    bootargs: str = ""
    platform: PlatformParams = field(default_factory=endpoint_platform_params)
    # 内核装载物理地址; 取 None 时不给 --kernel 指定地址.
    kernel_load_addr: int | None = None

    def kernel_range(self) -> AddrRange | None:
        """返回内核映像实际装载的物理区间; 无法确定时返回 None."""
        if self.kernel_load_addr is None:
            return None
        try:
            size = self.kernel_path.stat().st_size
        except OSError:
            return None
        if size <= 0:
            return None
        return AddrRange(self.kernel_load_addr, size)

    def network_ranges(self) -> AddrRangeSet:
        """返回内核中网络协议栈实现所在的物理地址区间集合."""
        if self.symbols_path is None or self.kernel_load_addr is None:
            return AddrRangeSet()
        text = network_symbol_offsets(self.symbols_path)
        return parse_offset_ranges(text, self.kernel_load_addr)


@dataclass(frozen=True, slots=True)
class LaunchOptions:
    """构造启动命令时的可选参数."""

    protocol: str = "tcp"
    addressing: EndpointAddressing | None = None
    result_image: Path | None = None
    snapshot_dir: Path | None = None
    trace_path: Path | None = None


@dataclass(frozen=True, slots=True)
class LaunchPaths:
    """启动端点时使用的可写产物路径与快照目录."""

    result_images: dict[str, Path] = field(default_factory=dict)
    trace_paths: dict[str, Path] = field(default_factory=dict)
    snapshot_dir: Path | None = None


@dataclass(frozen=True, slots=True)
class SnapshotTarget:
    """本次端点启动对应的快照文件与 /init 入口地址."""

    path: Path
    init_entry: int


@dataclass(frozen=True, slots=True)
class EndpointLaunch:
    """一个端点的映像、平台配置与运行时长."""

    image: EndpointImage
    endpoint: EndpointConfig
    timeout_s: float = 60.0
    protocol: str = "tcp"
    # 只读查询服务端口; 取 0 表示不启动.
    query_port: int = 0
    # 端点写入载荷结果的 virtio-blk 镜像路径; 取 None 时不挂载.
    result_image: Path | None = None
    # 启动快照缓存目录; 取 None 时不使用快照.
    snapshot_dir: Path | None = None
    # 父进程预先解析出的快照路径与入口; 取 None 时由子进程解析.
    snapshot_path: Path | None = None
    snapshot_init_entry: int = 0
    # 基本块执行轨迹导出路径; 取 None 时不追踪.
    trace_path: Path | None = None


@dataclass(frozen=True, slots=True)
class KernelCoverage:
    """一个端点内核映像区域的覆盖统计."""

    report: CoverageReport
    region: AddrRange

    @property
    def coverage_ratio(self) -> float:
        if self.region.size <= 0:
            return 0.0
        return self.report.covered_bytes / self.region.size

    def to_json(self) -> dict:
        data = self.report.to_summary_json()
        data["region_base"] = self.region.base_addr
        data["region_size"] = self.region.size
        data["coverage_ratio"] = self.coverage_ratio
        return data


@dataclass(frozen=True, slots=True)
class RunPaths:
    """运行输入、输出与缓存目录."""

    output: Path
    snapshot_dir: Path | None = None
    corpus_dir: Path | None = None

    def trace_path(self, role: str) -> Path:
        """返回指定角色在输出目录中的基本块轨迹路径."""
        return self.output / TRACE_DIR / f"{role}.trace"


@dataclass(frozen=True, slots=True, kw_only=True)
class TransferBase:
    """配置层与结果层共用的传输测试基本参数."""

    payload_bytes: int
    capture: str = "meta"
    protocol: str = "tcp"
    chunk_size: int = 0
    mode: str = "shared"


@dataclass(frozen=True, slots=True)
class TransportConfig(TransferBase):
    """端点传输、链路策略与协议载荷参数."""

    addressing: EndpointAddressing = field(default_factory=EndpointAddressing)
    # 随机丢包、破坏、延迟与重传策略; 取 None 时只按动作表转发.
    policy: PolicySource | None = None
    # 共享传输的子进程入口; 取 None 时使用 launch.run_endpoint.
    runner: Callable[[EndpointLaunch, object], None] | None = None
    schedule: Path | None = None
    # 乱序策略每个方向最多积压的帧数.
    reorder_window: int = DEFAULT_REORDER_WINDOW


@dataclass(frozen=True, slots=True)
class TimeoutConfig:
    """会话与端点各阶段的超时上限."""

    timeout_s: float
    ready_timeout_s: float = DEFAULT_READY_TIMEOUT_S
    idle_timeout_s: float = DEFAULT_IDLE_TIMEOUT_S
    semantic_timeout_s: float = DEFAULT_SEMANTIC_TIMEOUT_S


@dataclass(frozen=True, slots=True)
class FuzzConfig:
    """模糊测试、覆盖率与复现参数."""

    rounds: int = 1
    fuzz_time_s: float = 0.0
    target_protocol: str | None = None
    is_reliable_dependencies: bool = False
    is_coverage_enabled: bool = False
    verify_seed: Path | None = None
    verify_repeats: int = 1
    reference_log: Path | None = None


@dataclass(frozen=True, slots=True)
class RunConfig:
    """一次传输测试的部署、路径、传输、超时与模糊测试配置."""

    deployment: Deployment
    paths: RunPaths
    transport: TransportConfig
    timeouts: TimeoutConfig
    fuzz: FuzzConfig = field(default_factory=FuzzConfig)
    # 是否在标准输出打印启动信息与完整结果摘要.
    is_verbose: bool = False
    # 只准备端点启动快照, 不运行传输测试.
    is_snapshot_only: bool = False

    def on_block_coverage(self, update: CoverageUpdate) -> None:
        policy = self.transport.policy
        if policy is not None and (update.blocks or update.transitions):
            policy.on_block_coverage(update)

    def on_round_outcome(self, is_changed: bool) -> None:
        policy = self.transport.policy
        if policy is not None:
            policy.on_round_outcome(is_changed)

    def add_sequence(self, sequence: SeedSequence) -> None:
        policy = self.transport.policy
        if policy is not None:
            policy.add_sequence(sequence)

    def endpoint_image(self, role: str) -> EndpointImage:
        if role == "tx":
            return self.deployment.sender
        return self.deployment.receiver

    def read_coverage_reports(
        self,
    ) -> CoveragePair:
        """读取各角色轨迹一次, 同时生成网络区间与内核区间覆盖."""
        reports: dict[str, CoverageReport | None] = {
            "tx": None,
            "rx": None,
        }
        kernel_coverage: dict[str, KernelCoverage] = {}
        for role in ROLES:
            image = self.endpoint_image(role)
            path = self.paths.trace_path(role)
            if not path.is_file():
                continue
            try:
                data = BlockTraceArchive(path).load()
            except OSError, TraceFormatError:
                continue
            ranges = image.network_ranges()
            reports[role] = (
                CoverageReport.from_trace_ranges(data, ranges)
                if ranges
                else CoverageReport.from_trace(data)
            )
            region = image.kernel_range()
            if region is not None:
                report = CoverageReport.from_trace_ranges(
                    data,
                    AddrRangeSet((region,)),
                )
                kernel_coverage[role] = KernelCoverage(
                    report=report,
                    region=region,
                )
        return (
            BlockCoverage(sender=reports["tx"], receiver=reports["rx"]),
            kernel_coverage,
        )

    def kernel_range(self, role: str) -> AddrRange | None:
        """返回端点内核映像所在物理区间; 映像不存在时返回 None."""
        return self.endpoint_image(role).kernel_range()

    def read_kernel_coverage(self) -> dict[str, KernelCoverage]:
        """读取输出目录中两端内核区域的覆盖统计."""
        coverage: dict[str, KernelCoverage] = {}
        for role in ROLES:
            region = self.kernel_range(role)
            if region is None:
                continue
            ranges = AddrRangeSet((region,))
            report = CoverageReport.read_trace(
                self.paths.trace_path(role),
                ranges,
            )
            if report is not None:
                coverage[role] = KernelCoverage(
                    report=report,
                    region=region,
                )
        return coverage

    def filter_update(self, update: CoverageUpdate) -> CoverageUpdate:
        ranges = AddrRangeSet(
            region
            for image in (self.deployment.sender, self.deployment.receiver)
            for region in image.network_ranges()
        )
        if not ranges:
            return update
        return update.filter_ranges(ranges)


@dataclass(frozen=True, slots=True)
class EndpointResult:
    """一个端点的退出码与日志标记."""

    role: str
    os: str
    log_path: Path
    returncode: int | None
    is_ready: bool
    is_complete: bool
    crash: CrashInfo | None = None
    timings: dict[str, float] = field(default_factory=dict)

    @property
    def is_crashed(self) -> bool:
        return self.crash is not None and self.crash.is_crash

    def to_json(self) -> dict:
        return {
            "role": self.role,
            "os": self.os,
            "log": str(self.log_path),
            "returncode": self.returncode,
            "ready": self.is_ready,
            "complete": self.is_complete,
            "is_crashed": self.is_crashed,
            "crash": self.crash.to_json() if self.crash else None,
            "timings": self.timings,
        }


@dataclass(frozen=True, slots=True)
class BrokerResult:
    """Broker 日志、统计与查询端口."""

    log_path: Path
    summary: str
    metrics: dict = field(default_factory=dict)
    query_ports: dict[str, int] = field(default_factory=dict)
    mutations: MutationRecords = ()


@dataclass(frozen=True, slots=True)
class BlockCoverage:
    """发送端与接收端的基本块覆盖报告."""

    sender: CoverageReport | None = None
    receiver: CoverageReport | None = None

    def reports(self) -> CoverageReports:
        return tuple(
            report for report in (self.sender, self.receiver) if report
        )

    def coverage_update(self) -> CoverageUpdate:
        return CoverageUpdate.from_reports(self.reports())


@dataclass(frozen=True, slots=True)
class CoverageResult:
    """基本块与内核覆盖结果."""

    count: int = 0
    sender: CoverageReport | None = None
    receiver: CoverageReport | None = None
    sender_kernel: KernelCoverage | None = None
    receiver_kernel: KernelCoverage | None = None

    @property
    def block_coverage(self) -> BlockCoverage | None:
        if self.sender is None and self.receiver is None:
            return None
        return BlockCoverage(sender=self.sender, receiver=self.receiver)


@dataclass(frozen=True, slots=True)
class RunResult(TransferBase):
    """一次传输测试的完整结果."""

    sender: EndpointResult
    receiver: EndpointResult
    broker: BrokerResult
    duration_ms: int
    timed_out: bool
    timeout_layer: str | None = None
    coverage: CoverageResult = field(default_factory=CoverageResult)
    timings: dict[str, object] = field(default_factory=dict)

    @property
    def is_crashed(self) -> bool:
        return self.sender.is_crashed or self.receiver.is_crashed

    @property
    def is_success(self) -> bool:
        endpoints = (self.sender, self.receiver)
        return bool(
            not self.timed_out
            and not self.is_crashed
            and all(item.returncode == 0 for item in endpoints)
            and all(item.is_ready for item in endpoints)
            and all(item.is_complete for item in endpoints)
        )

    def to_json(self) -> dict:
        block_coverage = {}
        kernel_coverage = {}
        for role, block, kernel in (
            ("tx", self.coverage.sender, self.coverage.sender_kernel),
            ("rx", self.coverage.receiver, self.coverage.receiver_kernel),
        ):
            block_coverage[role] = (
                block.to_summary_json() if block is not None else None
            )
            kernel_coverage[role] = (
                kernel.to_json() if kernel is not None else None
            )
        return {
            "frame": self.protocol,
            "payload_bytes": self.payload_bytes,
            "chunk_size": self.chunk_size,
            "capture": self.capture,
            "transport": self.mode,
            "duration_ms": self.duration_ms,
            "timed_out": self.timed_out,
            "timeout_layer": self.timeout_layer,
            "coverage_count": self.coverage.count,
            "block_coverage": block_coverage,
            "kernel_coverage": kernel_coverage,
            "is_crashed": self.is_crashed,
            "broker_log": str(self.broker.log_path),
            "broker_summary": self.broker.summary,
            "broker_metrics": self.broker.metrics,
            "query_ports": self.broker.query_ports,
            "timings": self.timings,
            "sender": self.sender.to_json(),
            "receiver": self.receiver.to_json(),
            "is_success": self.is_success,
        }


__all__ = [
    "BrokerResult",
    "CoverageResult",
    "CrashInfo",
    "EndpointImage",
    "EndpointLaunch",
    "EndpointResult",
    "FuzzConfig",
    "KernelCoverage",
    "LaunchOptions",
    "LaunchPaths",
    "RunConfig",
    "RunPaths",
    "RunResult",
    "SnapshotTarget",
    "TimeoutConfig",
    "TransferBase",
    "TransportConfig",
]
