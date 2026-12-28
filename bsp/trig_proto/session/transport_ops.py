# SPDX-LICENSE-IDENTIFIER: MIT
"""RunSession 的传输建立、链路接线与资源回收操作."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile

from bsp.trig_proto.args import launch_commands
from bsp.trig_proto.consts import (
    CONNECT_TIMEOUT_S,
    RESULT_DIR,
    ROLES,
    WORK_DIR_PREFIX,
)
from bsp.trig_proto.prepare import prepare_endpoint_disks
from bsp.trig_proto.process import EndpointProcess
from bsp.trig_proto.session.endpoints import spawn_shared_endpoint
from bsp.trig_proto.types import LaunchPaths
from pyremu.basic_types import ObjectTriple
from pyremu.trace import BlockTracer
from pyremu.utils.file_ops import copy_file_prefix

EndpointHandle = ObjectTriple


class SessionTransportOps:
    """传输建立与回收的混入类."""

    _is_trace_mismatch_warned = False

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
        commands = launch_commands(
            self.config.deployment,
            self.socket_path,
            protocol=self.config.transport.protocol,
            addressing=self.config.transport.addressing,
            paths=LaunchPaths(
                result_images=dict(self._result_images),
                trace_paths=self._trace_paths() or {},
                snapshot_dir=self.config.paths.snapshot_dir,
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

    def _is_trace_enabled(self) -> bool:
        """检查当前配置与库是否支持轨迹; 不采集覆盖时直接返回假."""
        if not self.config.fuzz.is_coverage_enabled:
            return False
        if BlockTracer.is_enabled():
            return True
        trace_env = os.environ.get("PYREMU_EXEC_TRACE")
        if not self._is_trace_mismatch_warned and trace_env not in (
            None,
            "",
            "0",
        ):
            type(self)._is_trace_mismatch_warned = True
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
        return self.config.paths.trace_path(role)

    def _trace_paths(self) -> dict[str, Path] | None:
        if not self._is_trace_enabled():
            return None
        return {role: self.config.paths.trace_path(role) for role in ROLES}

    def _prepare_result_images(self) -> None:
        if self._worker_pool is not None and self._worker_pool.is_usable:
            self._result_images = self._worker_pool.prepare_results()
            return
        if self._result_work_dir is not None:
            self._result_work_dir.cleanup()
        work_dir = tempfile.TemporaryDirectory(prefix=WORK_DIR_PREFIX)
        base = Path(work_dir.name)
        paths = {role: base / f"{role}.bin" for role in ROLES}
        try:
            prepare_endpoint_disks(self.config, paths)
        except BaseException:
            work_dir.cleanup()
            raise
        self._result_work_dir = work_dir
        self._result_images = paths

    def _finish_result_images(self) -> None:
        work_dir = self._result_work_dir
        if work_dir is None:
            return
        destination = self.config.paths.output / RESULT_DIR
        destination.mkdir(parents=True, exist_ok=True)
        length = self.config.transport.payload_bytes
        for role in ROLES:
            source = self._result_images.get(role)
            if source is not None and Path(source).is_file():
                copy_file_prefix(
                    Path(source),
                    destination / f"{role}.bin",
                    length,
                )
        self._result_images.clear()
        work_dir.cleanup()
        self._result_work_dir = None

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
                self.config.paths.output / f"{role}.log",
                self.config.timeouts.timeout_s,
                self._trace_path(role),
            )

    def _start_shared_endpoints(self) -> None:
        pending: dict[str, EndpointHandle] = {}
        for role in ROLES:
            process, connection, stream, query_port = spawn_shared_endpoint(
                self.config,
                self._hub,
                role,
                self._result_images[role],
                self._trace_path(role),
            )
            self._query_ports[role] = query_port
            pending[role] = (process, connection, stream)
        for role, (process, connection, stream) in pending.items():
            self._log_connections[role] = connection
            self.processes[role] = EndpointProcess.from_shared(
                role,
                process,
                stream,
                self.config.paths.output / f"{role}.log",
                self.config.transport.payload_bytes,
            )

    def _start_endpoint(
        self,
        role: str,
        command: list[str],
    ) -> None:
        self.processes[role] = EndpointProcess.from_command(
            role,
            command,
            self.config.paths.output / f"{role}.log",
            self.config.transport.payload_bytes,
        )

    def _wait_connected(self, role: str) -> None:
        if not self.broker.wait_connected((role,), CONNECT_TIMEOUT_S):
            raise RuntimeError(f"端点 {role} 未连接 Broker")


__all__ = ["SessionTransportOps"]
