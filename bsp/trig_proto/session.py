# SPDX-LICENSE-IDENTIFIER: MIT
"""协议栈传输测试的运行期: Broker、两个端点与结果汇总.

默认传输方式为共享内存: 先在父进程建立四组共享队列, 再用 spawn 启动两个
端点进程, 最后由父进程启动 Broker 线程. 端点按 ``--transport socket`` 运行时
改为各自的子进程经 Unix 套接字连接 Broker.
"""

from __future__ import annotations

from collections.abc import Callable
import json
import multiprocessing
import os
from pathlib import Path
import threading
import time

from bsp.trig_proto import launch
from bsp.trig_proto.consts import (
    COMPLETION_IDLE_GRACE_S,
    CONNECT_TIMEOUT_S,
    ETH_PROTOCOLS,
    ROLES,
)
from bsp.trig_proto.deploy import LaunchPaths
from bsp.trig_proto.prepare import (
    build_endpoint_launch,
    prepare_endpoint_disks,
)
from bsp.trig_proto.process import EndpointProcess
from bsp.trig_proto.report import (
    read_block_coverage,
    read_kernel_coverage,
    trace_path,
)
from bsp.trig_proto.types import (
    EndpointImage,
    EndpointResult,
    RunConfig,
    RunResult,
)
from bsp.trig_proto.worker import run_shared_endpoint
from bsp.trig_proto.worker_pool import EndpointWorkerPool
from pyremu.crypto import sha256_hex
from pyremu.proto_diff.broker import BrokerConfig, BrokerServer
from pyremu.proto_diff.frame_link import FrameSchedule
from pyremu.proto_diff.frame_link.semantics import SemanticModel
from pyremu.proto_diff.fuzz.corpus import (
    block_coverage_tokens,
    CoverageCorpus,
)
from pyremu.proto_diff.packet import FrameParser
from pyremu.proto_diff.protocols import ble, eth, ieee802154
from pyremu.proto_diff.shm_link import SharedFrameHub
from pyremu.sock.tcp import allocate_port
from pyremu.trace import BlockTracer
from pyremu.utils.file_ops import file_lock

# 协议到 Broker 帧解析器工厂的映射.
FRAME_PARSERS: dict[str, Callable[[], FrameParser]] = {
    **{name: eth.default_frame_parser for name in ETH_PROTOCOLS},
    "hci": ble.BleParser,
    "ieee802154": ieee802154.default_frame_parser,
}

# 协议到语义模型工厂的映射; 未登记的协议不收集语义反馈.
SEMANTIC_MODELS: dict[
    str,
    Callable[[int | None], SemanticModel],
] = {
    **{name: eth.default_semantic_model for name in ETH_PROTOCOLS},
    "hci": ble.default_semantic_model,
}


class RunSession:
    """一次传输测试的运行期状态."""

    # 当前进程内是否已经提示过 trace 环境变量与加速执行库不匹配.
    _is_trace_mismatch_warned = False

    def __init__(
        self,
        config: RunConfig,
        worker_pool: EndpointWorkerPool | None = None,
    ) -> None:
        self.config = config
        self._worker_pool = worker_pool
        self._owns_hub = False
        if (
            config.transport == "shared"
            and worker_pool is not None
            and worker_pool.is_usable
        ):
            self._hub = worker_pool.hub
        elif config.transport == "shared":
            self._hub = SharedFrameHub.create()
            self._owns_hub = True
        else:
            self._hub = None
        self.socket_path = (
            None if self._hub is not None else config.output / "broker.sock"
        )
        self.broker_log = config.output / "broker.jsonl.gz"
        self.processes: dict[str, EndpointProcess] = {}
        self._log_connections: dict[str, object] = {}
        self.broker = BrokerServer(
            self._broker_config(),
            links=None if self._hub is None else self._hub.broker_links(),
        )
        self.started = time.monotonic()
        self.timed_out = False
        self._timeout_layer: str | None = None
        self._query_ports: dict[str, int] = {}
        self._result_images: dict[str, os.PathLike | Path] = {}

    def run(self) -> RunResult:
        self._start()
        try:
            self._wait_test()
        finally:
            self._stop()
        result = self._result()
        if result.is_crashed:
            self._record_crash(result)
        else:
            self._record_corpus(result)
        return result

    def _start(self) -> None:
        try:
            self._start_transport()
        except BaseException:
            self._stop()
            raise

    def _start_transport(self) -> None:
        self._prepare_result_images()
        if self._hub is not None:
            if self._can_reuse_workers():
                self._start_reusable_endpoints()
            else:
                self._start_shared_endpoints()
            self._start_broker()
            if not self.broker.wait_connected(ROLES, CONNECT_TIMEOUT_S):
                raise RuntimeError("Broker 未安装端点链路")
            return
        self._start_broker()
        commands = self.config.deployment.launch_commands(
            self.socket_path,
            protocol=self.config.protocol,
            addressing=self.config.addressing,
            paths=LaunchPaths(
                result_images=dict(self._result_images),
                trace_paths=self._trace_paths() or {},
                snapshot_dir=self.config.snapshot_dir,
            ),
        )
        sender_cmd, receiver_cmd = commands
        self._start_endpoint("tx", sender_cmd)
        self._wait_connected("tx")
        self._start_endpoint("rx", receiver_cmd)
        self._wait_connected("rx")

    def _stop(self) -> None:
        # 先关闭链路并唤醒对端接收线程, 再终止端点进程. 反过来会先终止仍阻塞
        # 在共享条件变量上的端点线程, 使后续 close 等待已死亡的等待者.
        # 分步收尾: Ctrl+C 打断某一步时仍继续释放其余资源, 最后再抛出第一个异常.
        errors: list[BaseException] = []
        self._attempt(self.broker.stop, errors)
        self._stop_processes(errors)
        self._stop_hub(errors)
        if errors:
            raise errors[0]

    def _stop_processes(self, errors: list[BaseException]) -> None:
        for process in self.processes.values():
            self._attempt(process.stop, errors)
        for connection in self._log_connections.values():
            self._attempt(connection.close, errors)
        self._log_connections.clear()

    def _stop_hub(self, errors: list[BaseException]) -> None:
        if self._hub is None or not self._owns_hub:
            return
        self._attempt(
            lambda: self._hub.close(self.broker.config.link_close_timeout_s),
            errors,
        )
        self._attempt(self._hub.unlink, errors)

    @staticmethod
    def _attempt(action, errors: list[BaseException]) -> None:
        try:
            action()
        except BaseException as exc:
            errors.append(exc)

    @staticmethod
    def _is_trace_enabled() -> bool:
        """检查当前库是否支持轨迹; 环境变量要求启用而库不支持时提示一次."""
        if BlockTracer.is_enabled():
            return True
        trace_env = os.environ.get("PYREMU_EXEC_TRACE")
        if (
            not RunSession._is_trace_mismatch_warned
            and trace_env not in (None, "", "0")
        ):
            RunSession._is_trace_mismatch_warned = True
            print(
                "test-proto: PYREMU_EXEC_TRACE 已启用, 但当前加速执行库未以 "
                "trace 特性构建, 不生成轨迹与内核覆盖率",
                flush=True,
            )
        return False

    def _trace_path(self, role: str) -> Path | None:
        """返回当前轮该角色的基本块轨迹路径; 未启用追踪时返回 None."""
        if not self._is_trace_enabled():
            return None
        return trace_path(self.config.output, role)

    def _trace_paths(self) -> dict[str, Path] | None:
        if not self._is_trace_enabled():
            return None
        return {role: trace_path(self.config.output, role) for role in ROLES}

    def _broker_config(self) -> BrokerConfig:
        schedule = (
            FrameSchedule.load(self.config.schedule)
            if self.config.schedule is not None
            else FrameSchedule(events={})
        )
        if self.config.policy is not None:
            schedule = FrameSchedule(
                events=schedule.events,
                capture=schedule.capture,
                replay_sources=schedule.replay_sources,
                policy=self.config.policy,
            )
        return BrokerConfig(
            socket_path=self.socket_path,
            frame_parser=self._frame_parser(),
            schedule=schedule,
            policy_seed=schedule.policy.seed if schedule.policy else None,
            names=ROLES,
            capture=self.config.capture,
            log_path=self.broker_log,
            semantic_model=self._semantic_model(),
            reorder_window=self.config.reorder_window,
        )

    def _semantic_model(self) -> SemanticModel | None:
        factory = SEMANTIC_MODELS.get(self.config.protocol)
        if factory is None:
            return None
        timeout_s = self.config.semantic_timeout_s
        timeout_ms = int(timeout_s * 1000) if timeout_s > 0 else None
        return factory(timeout_ms)

    def _frame_parser(self) -> FrameParser:
        """按协议选择 Broker 的帧解析器."""
        factory = FRAME_PARSERS.get(self.config.protocol)
        if factory is None:
            raise ValueError(f"未知协议: {self.config.protocol}")
        return factory()

    def _prepare_result_images(self) -> None:
        if (
            self._worker_pool is not None
            and self._worker_pool.is_usable
        ):
            self._result_images = self._worker_pool.prepare_results()
            return
        self._result_images = prepare_endpoint_disks(self.config)

    def _record_corpus(self, result: RunResult) -> None:
        corpus_dir = self.config.corpus_dir
        if corpus_dir is None:
            return
        policy = self.config.policy
        policy_json = policy.to_json() if policy is not None else None
        seed = policy.seed if policy is not None else 0
        payload = {
            "protocol": self.config.protocol,
            "bytes": self.config.bytes,
            "chunk_size": self.config.chunk_size,
            "transport": self.config.transport,
            "target_protocol": self.config.target_protocol,
            "reliable_dependencies": self.config.is_reliable_dependencies,
            "outcome": {
                "is_success": result.is_success,
                "timed_out": result.timed_out,
                "timeout_layer": result.timeout_layer,
            },
            "policy": policy_json,
        }
        coverage = set(self.broker.coverage_tokens())
        coverage.update(
            block_coverage_tokens(
                (result.sender_coverage, result.receiver_coverage)
            )
        )
        sequence = self.broker.captured_sequence()
        lock_path = corpus_dir.parent / f".{corpus_dir.name}.lock"
        with file_lock(lock_path):
            corpus = CoverageCorpus(corpus_dir / "corpus.json")
            corpus.record(
                payload,
                coverage,
                seed=seed,
                sequence=sequence,
            )

    def _record_crash(self, result: RunResult) -> None:
        corpus_dir = self.config.corpus_dir
        if corpus_dir is None:
            return
        payload = {
            "protocol": self.config.protocol,
            "bytes": self.config.bytes,
            "chunk_size": self.config.chunk_size,
            "timeout_layer": result.timeout_layer,
            "sender": result.sender.to_json(),
            "receiver": result.receiver.to_json(),
            "sequence": [
                item.to_json() for item in self.broker.captured_sequence()
            ],
        }
        text = (
            json.dumps(
                payload,
                ensure_ascii=False,
                indent=2,
                sort_keys=True,
            )
            + "\n"
        )
        digest = sha256_hex(text)[:16]
        directory = corpus_dir / "crashes"
        directory.mkdir(parents=True, exist_ok=True)
        (directory / f"crash-{digest}.json").write_text(
            text,
            encoding="utf-8",
        )

    def _start_broker(self) -> None:
        try:
            self.broker.start()
        except OSError as exc:
            target = self.socket_path or "共享内存链路"
            raise RuntimeError(f"Broker 无法启动 {target}") from exc

    def _can_reuse_workers(self) -> bool:
        return (
            self._hub is not None
            and self._worker_pool is not None
            and self._worker_pool.is_usable
        )

    def _start_reusable_endpoints(self) -> None:
        if self._worker_pool is None or self._hub is None:
            raise RuntimeError("未配置常驻端点 worker")
        self._worker_pool.reset_links()
        self._query_ports = self._worker_pool.query_ports
        for role in ROLES:
            self.processes[role] = self._worker_pool.start_round(
                role,
                self.config.output / f"{role}.log",
                self.config.timeout_s,
                self._trace_path(role),
            )
        query_ports = self.config.output / "query-ports.json"
        query_ports.write_text(
            json.dumps(self._query_ports, indent=2) + "\n",
            encoding="utf-8",
        )

    def _start_shared_endpoints(self) -> None:
        pending: dict[str, tuple[multiprocessing.Process, object, object]] = {}
        for role in ROLES:
            pending[role] = self._spawn_shared_endpoint(role)
        for role, (process, connection, stream) in pending.items():
            self._log_connections[role] = connection
            self.processes[role] = EndpointProcess.from_shared(
                role,
                process,
                stream,
                self.config.output / f"{role}.log",
                self.config.bytes,
            )
        query_ports = self.config.output / "query-ports.json"
        query_ports.write_text(
            json.dumps(self._query_ports, indent=2) + "\n",
            encoding="utf-8",
        )

    @staticmethod
    def _process_context():
        """单线程时使用 fork 复用模块与解释器状态, 否则使用 spawn."""
        methods = multiprocessing.get_all_start_methods()
        if "fork" in methods and threading.active_count() == 1:
            return multiprocessing.get_context("fork")
        return multiprocessing.get_context("spawn")

    def _spawn_shared_endpoint(
        self,
        role: str,
    ) -> tuple[multiprocessing.Process, object, object]:
        query_port = allocate_port()
        self._query_ports[role] = query_port
        endpoint_launch = build_endpoint_launch(
            self.config,
            role,
            self._result_images[role],
            query_port,
            trace_path=self._trace_path(role),
        )
        context = self._process_context()
        read_conn, write_conn = context.Pipe(duplex=False)
        process = context.Process(
            target=run_shared_endpoint,
            args=(
                endpoint_launch,
                self._hub.endpoint_link(role),
                write_conn,
                self.config.runner or launch.run_endpoint,
            ),
            name=f"endpoint-{role}",
        )
        try:
            process.start()
        except BaseException:
            read_conn.close()
            write_conn.close()
            raise
        write_conn.close()
        stream = os.fdopen(read_conn.fileno(), "rb", closefd=False)
        return process, read_conn, stream

    def _start_endpoint(
        self,
        role: str,
        command: list[str],
    ) -> None:
        self.processes[role] = EndpointProcess.from_command(
            role,
            command,
            self.config.output / f"{role}.log",
            self.config.bytes,
        )

    def _wait_connected(self, role: str) -> None:
        if not self.broker.wait_connected((role,), CONNECT_TIMEOUT_S):
            raise RuntimeError(f"端点 {role} 未连接 Broker")

    def _wait_test(self) -> bool:
        total_deadline = self.started + self.config.timeout_s
        ready_deadline, ready_layer = self._ready_deadline(total_deadline)
        if not _wait_all(
            [
                process.wait_ready
                for process in self.processes.values()
            ],
            ready_deadline,
        ):
            if time.monotonic() >= ready_deadline:
                self._mark_timeout(ready_layer)
            return False
        if not self._wait_completion(total_deadline):
            return False
        if not _wait_all(
            [
                process.wait_exit
                for process in self.processes.values()
            ],
            total_deadline,
        ):
            if time.monotonic() >= total_deadline:
                self._mark_timeout("total")
            return False
        return True

    def _ready_deadline(self, total_deadline: float) -> tuple[float, str]:
        if self.config.ready_timeout_s <= 0:
            return total_deadline, "total"
        deadline = self.started + self.config.ready_timeout_s
        if deadline < total_deadline:
            return deadline, "ready"
        return total_deadline, "total"

    def _wait_completion(self, total_deadline: float) -> bool:
        processes = tuple(self.processes.values())
        idle_timeout = self.config.idle_timeout_s
        activity = self._activity()
        idle_deadline = (
            time.monotonic() + idle_timeout if idle_timeout > 0 else None
        )
        if idle_deadline is not None:
            idle_deadline = min(idle_deadline, total_deadline)
        completion_deadline: float | None = None
        while True:
            if any(process.crash_info is not None for process in processes):
                return False
            if all(process.is_complete for process in processes):
                return True
            if any(
                process.is_exited and not process.is_complete
                for process in processes
            ):
                return False
            now = time.monotonic()
            if now >= total_deadline:
                self._mark_timeout("total")
                return False
            completion_deadline = self._completion_deadline(
                processes,
                completion_deadline,
                now,
                total_deadline,
                idle_timeout,
            )
            if self._is_idle_expired(
                idle_deadline,
                completion_deadline,
                now,
            ):
                self._mark_timeout("idle")
                return False
            current = self._activity()
            if current != activity:
                activity = current
                idle_deadline, completion_deadline = self._reset_deadlines(
                    idle_timeout,
                    total_deadline,
                    completion_deadline,
                    now,
                )
            deadline = min(
                total_deadline,
                idle_deadline or total_deadline,
                completion_deadline or total_deadline,
            )
            time.sleep(min(0.05, max(deadline - now, 0.001)))

    @staticmethod
    def _reset_deadlines(
        idle_timeout: float,
        total_deadline: float,
        completion_deadline: float | None,
        now: float,
    ) -> tuple[float | None, float | None]:
        idle_deadline = (
            min(total_deadline, now + idle_timeout)
            if idle_timeout > 0
            else None
        )
        if completion_deadline is not None:
            completion_deadline = min(
                total_deadline,
                now + COMPLETION_IDLE_GRACE_S,
            )
        return idle_deadline, completion_deadline

    @staticmethod
    def _completion_deadline(
        processes: tuple[EndpointProcess, ...],
        current: float | None,
        now: float,
        total_deadline: float,
        idle_timeout: float,
    ) -> float | None:
        if idle_timeout <= 0 or current is not None:
            return current
        if not any(process.is_complete for process in processes):
            return None
        return min(total_deadline, now + COMPLETION_IDLE_GRACE_S)

    @staticmethod
    def _is_idle_expired(
        idle_deadline: float | None,
        completion_deadline: float | None,
        now: float,
    ) -> bool:
        if idle_deadline is not None and now >= idle_deadline:
            return True
        return completion_deadline is not None and now >= completion_deadline

    def _activity(self) -> int:
        return self.broker.activity_count()

    def _mark_timeout(self, layer: str) -> None:
        self.timed_out = True
        self._timeout_layer = layer

    def _endpoint_result(self, role: str) -> EndpointResult:
        process = self.processes[role]
        return EndpointResult(
            role=role,
            os=self._image(role).os,
            log_path=process.log_path,
            returncode=process.returncode,
            is_ready=process.is_ready,
            is_complete=process.is_complete,
            crash=process.crash_info,
        )

    def _image(self, role: str) -> EndpointImage:
        if role == "tx":
            return self.config.deployment.sender
        return self.config.deployment.receiver

    def _result(self) -> RunResult:
        coverage = read_block_coverage(self.config.output)
        kernel_coverage = read_kernel_coverage(
            self.config,
            self.config.output,
        )
        return RunResult(
            sender=self._endpoint_result("tx"),
            receiver=self._endpoint_result("rx"),
            broker_log=self.broker_log,
            broker_summary=self.broker.summary(),
            broker_metrics=self.broker.metrics(),
            query_ports=dict(self._query_ports),
            bytes=self.config.bytes,
            chunk_size=self.config.chunk_size,
            capture=self.config.capture,
            transport=self.config.transport,
            protocol=self.config.protocol,
            duration_ms=int((time.monotonic() - self.started) * 1000),
            timed_out=self.timed_out,
            timeout_layer=self._timeout_layer,
            coverage_count=len(self.broker.coverage_tokens()),
            sender_coverage=coverage.get("tx"),
            receiver_coverage=coverage.get("rx"),
            sender_kernel_coverage=kernel_coverage.get("tx"),
            receiver_kernel_coverage=kernel_coverage.get("rx"),
        )


def _wait_all(waits, deadline: float) -> bool:
    for wait in waits:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not wait(remaining):
            return False
    return True
