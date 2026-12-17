# SPDX-LICENSE-IDENTIFIER: MIT
"""协议栈传输测试的配置与结果类型."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from bsp.trig_proto.config import EndpointAddressing, EndpointConfig
from bsp.trig_proto.consts import (
    DEFAULT_BOOTARGS,
    DEFAULT_IDLE_TIMEOUT_S,
    DEFAULT_RAM_MB,
    DEFAULT_READY_TIMEOUT_S,
    DEFAULT_REORDER_WINDOW,
    DEFAULT_SEMANTIC_TIMEOUT_S,
)
from pyremu.proto_diff.fuzz.policy import PolicySource

if TYPE_CHECKING:
    from bsp.trig_proto.deploy import Deployment


@dataclass(frozen=True)
class CrashInfo:
    """一次控制台崩溃摘要."""

    is_crash: bool
    marker: str
    call_trace: tuple[str, ...]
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


@dataclass(frozen=True)
class EndpointImage:
    """一个端点的引导映像与参数."""

    os: str
    firmware: Path
    kernel: Path
    initrd: Path
    ram_mb: int = DEFAULT_RAM_MB
    bootargs: str = DEFAULT_BOOTARGS
    # 通用装载器从结果盘读取并执行的载荷 ELF; 取 None 时直接引导 initramfs.
    payload: Path | None = None


@dataclass(frozen=True)
class LaunchOptions:
    """构造启动命令时的可选参数."""

    protocol: str = "tcp"
    addressing: EndpointAddressing | None = None
    result_image: Path | None = None
    snapshot_dir: Path | None = None


@dataclass(frozen=True)
class SnapshotTarget:
    """本次端点启动对应的快照文件与 /init 入口地址."""

    path: Path
    init_entry: int


@dataclass(frozen=True)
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


@dataclass(frozen=True)
class RunConfig:
    """一次传输测试的部署、传输方式、Broker 与输出参数."""

    deployment: Deployment
    output: Path
    bytes: int
    capture: str
    timeout_s: float
    schedule: Path | None
    transport: str = "shared"
    protocol: str = "tcp"
    addressing: EndpointAddressing = field(default_factory=EndpointAddressing)
    # 随机丢包、破坏、延迟与重传策略; 取 None 时只按动作表转发.
    policy: PolicySource | None = None
    # 共享传输的子进程入口; 取 None 时使用 launch.run_endpoint.
    runner: Callable[[EndpointLaunch, object], None] | None = None
    # 是否在标准输出打印启动信息与完整结果摘要.
    is_verbose: bool = False
    chunk_size: int = 0
    # 端点启动快照缓存目录; 取 None 时不使用快照.
    snapshot_dir: Path | None = None
    # 端点从会话创建到打印就绪标记的时间上限, 以秒计.
    ready_timeout_s: float = DEFAULT_READY_TIMEOUT_S
    # 端点就绪后无 Broker 帧活动的时间上限, 取 0 表示关闭.
    idle_timeout_s: float = DEFAULT_IDLE_TIMEOUT_S
    # 语义模型等待应答的时间上限, 取 0 表示关闭.
    semantic_timeout_s: float = DEFAULT_SEMANTIC_TIMEOUT_S
    # 乱序策略每个方向最多积压的帧数.
    reorder_window: int = DEFAULT_REORDER_WINDOW
    # 只准备端点启动快照, 不运行传输测试.
    is_snapshot_only: bool = False
    # 覆盖率语料目录; 取 None 时不保存语料.
    corpus_dir: Path | None = None
    # 内容变化与崩溃轮次导出种子的目录; 取 None 时不导出.
    seed_dir: Path | None = None
    # 同一载荷连续运行的轮数; 策略权重与语料跨轮保留.
    rounds: int = 1
    # 限时模糊测试总时长, 以秒计; 取 0 表示关闭.
    fuzz_time_s: float = 0.0
    # 只变异该协议的字段; 取 None 时按命令行变异字段选择.
    target_protocol: str | None = None
    # 是否关闭链路层丢包、乱序与重复, 使依赖协议保持可靠.
    is_reliable_dependencies: bool = False


@dataclass(frozen=True)
class EndpointResult:
    """一个端点的退出码与日志标记."""

    role: str
    os: str
    log_path: Path
    returncode: int | None
    is_ready: bool
    is_complete: bool
    crash: CrashInfo | None = None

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
        }


@dataclass(frozen=True)
class RunResult:
    """一次传输测试的完整结果."""

    sender: EndpointResult
    receiver: EndpointResult
    broker_log: Path
    broker_summary: str
    bytes: int
    capture: str
    duration_ms: int
    timed_out: bool
    transport: str = "shared"
    protocol: str = "tcp"
    chunk_size: int = 0
    broker_metrics: dict = field(default_factory=dict)
    query_ports: dict[str, int] = field(default_factory=dict)
    timeout_layer: str | None = None
    coverage_count: int = 0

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
        return {
            "frame": self.protocol,
            "bytes": self.bytes,
            "chunk_size": self.chunk_size,
            "capture": self.capture,
            "transport": self.transport,
            "duration_ms": self.duration_ms,
            "timed_out": self.timed_out,
            "timeout_layer": self.timeout_layer,
            "coverage_count": self.coverage_count,
            "is_crashed": self.is_crashed,
            "broker_log": str(self.broker_log),
            "broker_summary": self.broker_summary,
            "broker_metrics": self.broker_metrics,
            "query_ports": self.query_ports,
            "sender": self.sender.to_json(),
            "receiver": self.receiver.to_json(),
            "is_success": self.is_success,
        }


__all__ = [
    "CrashInfo",
    "EndpointImage",
    "EndpointLaunch",
    "EndpointResult",
    "LaunchOptions",
    "RunConfig",
    "RunResult",
    "SnapshotTarget",
]
