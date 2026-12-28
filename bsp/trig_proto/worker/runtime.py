# SPDX-LICENSE-IDENTIFIER: MIT
"""子进程侧常驻端点运行时的实现."""

from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
import queue
import threading
import time

from bsp.trig_proto import launch
from bsp.trig_proto.worker.stdio import (
    redirect_stdio_to_devnull,
    stdout_to_log,
)
from pyremu.basic_types import exceptions as basic_exceptions
from pyremu.emulator import Emulator
from pyremu.peripheral.virtio.net import VirtIONet
from pyremu.platform import PlatformConfig
from pyremu.proto_diff.shm_link import SharedNetLink
from pyremu.snapshot import SnapshotError, SnapshotTemplate
from pyremu.trace import BlockTraceAccumulator, BlockTracer
from pyremu.utils.wrapper import seize_err_if_any

_WORKER_SLICE_S = 0.05
# 启用轨迹时缩短单段执行时间, 使一段内产生的基本块不超过缓冲区容量.
_TRACE_SLICE_S = 0.01


@dataclass(slots=True)
class _RoundRun:
    """一轮常驻端点执行所需的模拟器、快照与计时上下文."""

    emu: Emulator
    template: SnapshotTemplate
    timeout_s: float
    trace_path: Path | None
    timings: dict[str, float]


class EndpointWorkerRuntime:
    """子进程侧常驻端点: 保留模拟器, 每轮从快照模板恢复并重新接入链路."""

    def __init__(
        self,
        endpoint_launch: launch.EndpointLaunch,
        link: SharedNetLink,
        command_connection,
        event_connection,
    ) -> None:
        self._launch = endpoint_launch
        self._link = link
        self._command = command_connection
        self._event = event_connection
        self._commands: queue.Queue = queue.Queue()
        self._stop_requested = threading.Event()
        self._snapshot_path: Path | None = None
        self._snapshot_template: SnapshotTemplate | None = None
        self._platform_config: dict | None = None
        self._emu: Emulator | None = None
        self._query_pair = None
        self._tracer: BlockTracer | None = None

    def run(self) -> None:
        redirect_stdio_to_devnull()
        try:
            self._load_snapshot_metadata()
            self._emu = self._create_emulator()
            self._query_pair = launch.start_query_service(
                self._emu,
                self._launch,
            )
        except Exception as exc:
            self._close_services()
            self._event.send(("fatal", str(exc)))
            return
        try:
            control = threading.Thread(
                target=self._control_loop,
                name=f"endpoint-{self._launch.endpoint.role}-control",
                daemon=True,
            )
            control.start()
            self._serve()
        finally:
            self._close_services()

    def _load_snapshot_metadata(self) -> None:
        snapshot_path = self._launch.snapshot_path
        if snapshot_path is None:
            raise SnapshotError("常驻端点缺少启动快照")
        template = SnapshotTemplate.load(snapshot_path)
        self._snapshot_path = snapshot_path
        self._snapshot_template = template
        self._platform_config = template.platform_config

    def _create_emulator(self) -> Emulator:
        platform_config = self._platform_config
        if platform_config is None:
            raise SnapshotError("常驻端点未加载快照元数据")
        config = PlatformConfig.from_dict(platform_config)
        launch.apply_result_image(
            config,
            self._launch.image,
            self._launch.result_image,
        )
        return Emulator(config, bootargs=self._launch.image.bootargs)

    def _close_services(self) -> None:
        launch.stop_query_service(self._query_pair)
        self._query_pair = None
        if self._emu is not None:
            self._emu.close()
            self._emu = None

    def _control_loop(self) -> None:
        try:
            self._receive_commands()
        except EOFError, OSError:
            self._commands.put(None)

    def _receive_commands(self) -> None:
        while True:
            message = self._command.recv()
            if message is None or message[0] == "quit":
                self._commands.put(None)
                return
            if message[0] == "stop":
                self._stop_requested.set()
                continue
            if message[0] == "run":
                self._stop_requested.clear()
                self._commands.put(message)

    def _serve(self) -> None:
        while True:
            message = self._commands.get()
            if message is None:
                return
            self._run_command(message)

    def _run_command(self, message: tuple) -> None:
        _, round_id, log_path, timeout_s, trace_path = message
        started = time.perf_counter()
        timings: dict[str, float] = {}
        returncode = self._run_round(
            Path(log_path),
            timeout_s,
            Path(trace_path) if trace_path is not None else None,
            timings,
        )
        timings["total_ms"] = (time.perf_counter() - started) * 1000.0
        try:
            self._event.send(("done", round_id, returncode, timings))
        except EOFError, OSError:
            self._commands.put(None)

    def _run_round(
        self,
        log_path: Path,
        timeout_s: float,
        trace_path: Path | None = None,
        timings: dict[str, float] | None = None,
    ) -> int:
        if self._stop_requested.is_set():
            return -15
        returncode = self._execute_round(
            log_path, timeout_s, trace_path, timings
        )
        return 1 if returncode is None else returncode

    @seize_err_if_any()
    def _execute_round(
        self,
        log_path: Path,
        timeout_s: float,
        trace_path: Path | None = None,
        timings: dict[str, float] | None = None,
    ) -> int:
        emu = self._emu
        template = self._snapshot_template
        if emu is None or template is None:
            raise SnapshotError("常驻端点尚未初始化")
        round_run = _RoundRun(
            emu=emu,
            template=template,
            timeout_s=timeout_s,
            trace_path=trace_path,
            timings={} if timings is None else timings,
        )
        with stdout_to_log(log_path), ExitStack() as stack:
            stack.callback(self._reset_offload)
            stack.callback(self._link.close)
            return self._run_attached(round_run, stack)

    def _run_attached(
        self,
        round_run: "_RoundRun",
        stack: ExitStack,
    ) -> int:
        self._reset_offload()
        t0 = time.perf_counter()
        round_run.template.restore(round_run.emu)
        round_run.timings["restore_ms"] = (time.perf_counter() - t0) * 1000.0
        tracer = self._attach_tracer(round_run.emu, round_run.trace_path)
        accumulator = (
            BlockTraceAccumulator() if tracer is not None else None
        )
        try:
            return self._run_attached_emulator(
                round_run, stack, tracer, accumulator
            )
        finally:
            self._export_trace(
                tracer, accumulator, round_run.trace_path, round_run.timings
            )

    def _run_attached_emulator(
        self,
        round_run: "_RoundRun",
        stack: ExitStack,
        tracer: BlockTracer | None,
        accumulator: BlockTraceAccumulator | None,
    ) -> int:
        t0 = time.perf_counter()
        protocol_link = launch.attach_protocol_link(
            round_run.emu,
            self._link,
            self._launch,
        )
        round_run.timings["attach_ms"] = (
            (time.perf_counter() - t0) * 1000.0
        )
        if protocol_link is not None:
            stack.callback(protocol_link.stop)
        t0 = time.perf_counter()
        result = self._run_emulator(
            round_run.emu,
            round_run.timeout_s,
            tracer,
            accumulator,
        )
        round_run.timings["run_ms"] = (time.perf_counter() - t0) * 1000.0
        return result

    def _export_trace(
        self,
        tracer: BlockTracer | None,
        accumulator: BlockTraceAccumulator | None,
        trace_path: Path | None,
        timings: dict[str, float],
    ) -> None:
        if tracer is None or accumulator is None or trace_path is None:
            return
        t0 = time.perf_counter()
        self._drain_trace(tracer, accumulator)
        accumulator.export(trace_path)
        timings["trace_ms"] = (time.perf_counter() - t0) * 1000.0

    def _attach_tracer(
        self,
        emu: Emulator,
        trace_path: Path | None,
    ) -> BlockTracer | None:
        if trace_path is None:
            return None
        if self._tracer is None:
            self._tracer = BlockTracer()
        self._tracer.reset()
        self._tracer.attach(emu)
        return self._tracer

    def _reset_offload(self) -> None:
        emu = self._emu
        if emu is None:
            return
        net = emu.peripherals.get("net0")
        if not isinstance(net, VirtIONet):
            return
        offload = net.native_offload
        if offload is not None:
            offload.reset()

    def _run_emulator(
        self,
        emu: Emulator,
        timeout_s: float,
        tracer: BlockTracer | None = None,
        accumulator: BlockTraceAccumulator | None = None,
    ) -> int:
        deadline = time.monotonic() + timeout_s if timeout_s > 0 else None
        max_slice = (
            _TRACE_SLICE_S if accumulator is not None else _WORKER_SLICE_S
        )
        while not self._stop_requested.is_set():
            slice_s = self._next_slice(deadline, max_slice)
            if slice_s is None:
                print("endpoint: timeout", flush=True)
                return 0
            try:
                is_done = self._run_slice(emu, slice_s)
            finally:
                if tracer is not None and accumulator is not None:
                    self._drain_trace(tracer, accumulator)
            if is_done:
                return 0
        return -15

    @staticmethod
    def _drain_trace(
        tracer: BlockTracer,
        accumulator: BlockTraceAccumulator,
    ) -> None:
        tracer.merge_into(accumulator)
        tracer.reset()

    @staticmethod
    def _next_slice(
        deadline: float | None,
        max_slice: float = _WORKER_SLICE_S,
    ) -> float | None:
        if deadline is None:
            return max_slice
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        return min(max_slice, remaining)

    @staticmethod
    def _run_slice(emu: Emulator, slice_s: float) -> bool:
        try:
            emu.run(timeout=slice_s, yield_every=0)
        except basic_exceptions.TimeoutError:
            return False
        return True


__all__ = ["EndpointWorkerRuntime"]
