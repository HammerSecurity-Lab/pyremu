# SPDX-LICENSE-IDENTIFIER: MIT
"""共享传输的子进程入口与限时模糊测试的常驻端点 worker.

本包在 ``__init__`` 中先导入 pyremu.emulator, 使 spawn 启动的子进程按同一
顺序建立 pyremu 的模块依赖, 规避平台层与内存层之间的循环导入.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager, ExitStack
from dataclasses import replace
import os
from pathlib import Path
import queue
import sys
import threading
import time

from bsp.trig_proto import launch
from bsp.trig_proto.consts import STOP_TIMEOUT_S
from bsp.trig_proto.process import EndpointOutputState
from pyremu.basic_types import exceptions as basic_exceptions
from pyremu.emulator import Emulator
from pyremu.peripheral.virtio.net import VirtIONet
from pyremu.platform import PlatformConfig
from pyremu.proto_diff.shm_link import SharedNetLink
from pyremu.snapshot import SnapshotArchive, SnapshotError
from pyremu.trace import BlockTraceAccumulator, BlockTracer
from pyremu.utils.wrapper import seize_err_if_any

_WORKER_SLICE_S = 0.05
# 启用轨迹时缩短单段执行时间, 使一段内产生的基本块不超过缓冲区容量.
_TRACE_SLICE_S = 0.01


def run_shared_endpoint(
    endpoint_launch: launch.EndpointLaunch,
    link: SharedNetLink,
    write_connection,
    runner: Callable[[launch.EndpointLaunch, SharedNetLink], None],
) -> None:
    """子进程入口: 把标准输出与标准错误接到日志管道, 再运行端点."""
    os.dup2(write_connection.fileno(), 1)
    os.dup2(write_connection.fileno(), 2)
    write_connection.close()
    sys.stdout = os.fdopen(1, "w", buffering=1, closefd=False)
    sys.stderr = os.fdopen(2, "w", buffering=1, closefd=False)
    try:
        runner(endpoint_launch, link)
    finally:
        link.close()


def _redirect_stdio_to_devnull() -> None:
    devnull = os.open(os.devnull, os.O_WRONLY)
    try:
        os.dup2(devnull, 1)
        os.dup2(devnull, 2)
    finally:
        os.close(devnull)
    sys.stdout = os.fdopen(1, "w", buffering=1, closefd=False)
    sys.stderr = os.fdopen(2, "w", buffering=1, closefd=False)


@contextmanager
def _stdout_to_log(log_path: Path) -> Iterator[None]:
    sys.stdout.flush()
    sys.stderr.flush()
    log_fd = os.open(
        log_path,
        os.O_WRONLY | os.O_APPEND | os.O_CREAT,
        0o644,
    )
    try:
        os.dup2(log_fd, 1)
        os.dup2(log_fd, 2)
    finally:
        os.close(log_fd)
    try:
        yield
    finally:
        sys.stdout.flush()
        sys.stderr.flush()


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
        self._platform_config: dict | None = None
        self._emu: Emulator | None = None
        self._query_pair = None
        self._tracer: BlockTracer | None = None

    def run(self) -> None:
        _redirect_stdio_to_devnull()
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
        metadata = SnapshotArchive(snapshot_path).read_metadata()
        platform = metadata.get("platform")
        config = platform.get("config") if isinstance(platform, dict) else None
        if not isinstance(config, dict):
            raise SnapshotError("快照缺少平台配置")
        self._snapshot_path = snapshot_path
        self._platform_config = config

    def _create_emulator(self) -> Emulator:
        platform_config = self._platform_config
        if platform_config is None:
            raise SnapshotError("常驻端点未加载快照元数据")
        config = replace(
            PlatformConfig.from_dict(platform_config),
            disk_image=(
                None
                if self._launch.result_image is None
                else str(self._launch.result_image)
            ),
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
        returncode = self._run_round(
            Path(log_path),
            timeout_s,
            Path(trace_path) if trace_path is not None else None,
        )
        try:
            self._event.send(("done", round_id, returncode))
        except EOFError, OSError:
            self._commands.put(None)

    def _run_round(
        self,
        log_path: Path,
        timeout_s: float,
        trace_path: Path | None = None,
    ) -> int:
        if self._stop_requested.is_set():
            return -15
        returncode = self._execute_round(log_path, timeout_s, trace_path)
        return 1 if returncode is None else returncode

    @seize_err_if_any()
    def _execute_round(
        self,
        log_path: Path,
        timeout_s: float,
        trace_path: Path | None = None,
    ) -> int:
        emu = self._emu
        snapshot_path = self._snapshot_path
        if emu is None or snapshot_path is None:
            raise SnapshotError("常驻端点尚未初始化")
        with _stdout_to_log(log_path), ExitStack() as stack:
            stack.callback(self._reset_offload)
            stack.callback(self._link.close)
            self._reset_offload()
            SnapshotArchive(snapshot_path).load(emu)
            tracer = self._attach_tracer(emu, trace_path)
            accumulator = (
                BlockTraceAccumulator() if tracer is not None else None
            )
            try:
                protocol_link = launch.attach_protocol_link(
                    emu,
                    self._link,
                    self._launch,
                )
                if protocol_link is not None:
                    stack.callback(protocol_link.stop)
                return self._run_emulator(
                    emu,
                    timeout_s,
                    tracer,
                    accumulator,
                )
            finally:
                if (
                    tracer is not None
                    and accumulator is not None
                    and trace_path is not None
                ):
                    self._drain_trace(tracer, accumulator)
                    accumulator.export(trace_path)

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
        accumulator.add_data(tracer.data())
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


def run_endpoint_worker(
    endpoint_launch: launch.EndpointLaunch,
    link: SharedNetLink,
    command_connection,
    event_connection,
) -> None:
    """常驻端点 worker 的进程入口."""
    EndpointWorkerRuntime(
        endpoint_launch,
        link,
        command_connection,
        event_connection,
    ).run()


class EndpointWorker:
    """父进程侧的常驻端点 worker 句柄."""

    def __init__(
        self,
        role: str,
        endpoint_launch: launch.EndpointLaunch,
        link: SharedNetLink,
        total_bytes: int,
        context,
    ) -> None:
        self.role = role
        self.endpoint_launch = endpoint_launch
        self._total_bytes = total_bytes
        self._round_index = 0
        self._current_round: WorkerRound | None = None
        self._round_lock = threading.Lock()
        self._alive = True
        self._fatal_message: str | None = None
        command_read, command_write = context.Pipe(duplex=False)
        event_read, event_write = context.Pipe(duplex=False)
        self._command = command_write
        self._event = event_read
        self._child_command = command_read
        self._child_event = event_write
        self._process = context.Process(
            target=run_endpoint_worker,
            args=(endpoint_launch, link, command_read, event_write),
            name=f"endpoint-{role}-worker",
            daemon=True,
        )
        self._started = False
        self._event_thread: threading.Thread | None = None

    def start_process(self) -> None:
        self._process.start()
        self._started = True
        self._child_command.close()
        self._child_event.close()

    def start_monitor(self) -> None:
        self._event_thread = threading.Thread(
            target=self._read_events,
            name=f"endpoint-{self.role}-worker-events",
            daemon=True,
        )
        self._event_thread.start()

    @property
    def is_alive(self) -> bool:
        return self._started and self._alive and self._process.is_alive()

    @property
    def fatal_message(self) -> str | None:
        return self._fatal_message

    def start_round(
        self,
        log_path: Path,
        timeout_s: float,
        trace_path: Path | None = None,
    ) -> WorkerRound:
        if not self.is_alive:
            raise RuntimeError(
                f"端点 worker 已退出: role={self.role}, "
                f"fatal={self._fatal_message}"
            )
        self._round_index += 1
        round_id = self._round_index
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_bytes(b"")
        worker_round = WorkerRound(
            self,
            round_id,
            log_path,
            self._total_bytes,
        )
        with self._round_lock:
            self._current_round = worker_round
        try:
            self._command.send(
                (
                    "run",
                    round_id,
                    str(log_path),
                    timeout_s,
                    None if trace_path is None else str(trace_path),
                )
            )
        except OSError, EOFError:
            worker_round.mark_worker_exited(-1)
        return worker_round

    def request_stop(self, round_id: int) -> None:
        if not self.is_alive:
            return
        try:
            self._command.send(("stop", round_id))
        except OSError, EOFError:
            return

    def _finish_round(
        self,
        round_id: int,
        returncode: int,
    ) -> None:
        with self._round_lock:
            current = self._current_round
            if current is None or current.round_id != round_id:
                return
            current.finish_round(returncode)

    def _read_events(self) -> None:
        try:
            self._receive_events()
        finally:
            self._alive = False
            with self._round_lock:
                current = self._current_round
            if current is not None:
                current.mark_worker_exited(-1)

    def _receive_events(self) -> None:
        while True:
            try:
                message = self._event.recv()
            except EOFError, OSError:
                return
            if message[0] == "done":
                self._finish_round(message[1], int(message[2]))
            elif message[0] == "fatal":
                self._fatal_message = str(message[1])

    def close(self) -> None:
        if self._started and self._process.is_alive():
            self._quit_process()
        self._alive = False
        with self._round_lock:
            current = self._current_round
        if current is not None:
            current.mark_worker_exited(-1)
        for stream in (self._command, self._event):
            try:
                stream.close()
            except OSError:
                pass

    def _quit_process(self) -> None:
        try:
            self._command.send(("quit",))
        except OSError, EOFError:
            pass
        self._process.join(timeout=STOP_TIMEOUT_S)
        if not self._process.is_alive():
            return
        self._process.kill()
        self._process.join(timeout=STOP_TIMEOUT_S)


class WorkerRound:
    """一轮常驻端点执行的监视器; 接口与 EndpointProcess 对齐."""

    def __init__(
        self,
        worker: EndpointWorker,
        round_id: int,
        log_path: Path,
        total_bytes: int,
    ) -> None:
        self._worker = worker
        self.round_id = round_id
        self.role = worker.role
        self.log_path = log_path
        self._output = EndpointOutputState(self.role, total_bytes)
        self._done = threading.Event()
        self._exited = threading.Event()
        self._returncode: int | None = None
        self._tail_thread = threading.Thread(
            target=self._tail_log,
            name=f"endpoint-{self.role}-round-{round_id}-log",
            daemon=True,
        )
        self._tail_thread.start()

    def _tail_log(self) -> None:
        stream = self._open_log_stream()
        if stream is None:
            self._output.refresh_crash()
            return
        try:
            while self._tail_next(stream):
                pass
        finally:
            stream.close()
            self._output.refresh_crash()

    def _open_log_stream(self):
        while True:
            try:
                return self.log_path.open("rb")
            except OSError:
                if self._done.is_set():
                    return None
                time.sleep(0.01)

    def _tail_next(self, stream) -> bool:
        line = stream.readline()
        if line:
            self._output.feed_line(line.decode("utf-8", errors="replace"))
            return True
        if self._done.is_set():
            return False
        time.sleep(0.01)
        return True

    def finish_round(self, returncode: int) -> None:
        self._returncode = returncode
        self._done.set()
        self._exited.set()

    def mark_worker_exited(self, returncode: int) -> None:
        if self._returncode is None:
            self._returncode = returncode
        self._done.set()
        self._exited.set()

    def wait_ready(self, timeout_s: float) -> bool:
        deadline = time.monotonic() + timeout_s
        while not self._output.is_ready:
            if self._exited.is_set() or self._output.crash_info is not None:
                return False
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            self._output.ready_event.wait(min(remaining, 0.05))
        return True

    def wait_exit(self, timeout_s: float) -> bool:
        return self._exited.wait(timeout_s)

    @property
    def returncode(self) -> int | None:
        return self._returncode

    @property
    def is_ready(self) -> bool:
        return self._output.is_ready

    @property
    def is_complete(self) -> bool:
        return self._output.is_complete

    @property
    def is_exited(self) -> bool:
        return self._exited.is_set()

    @property
    def crash_info(self):
        return self._output.crash_info

    def stop(self) -> None:
        if not self._exited.is_set():
            self._worker.request_stop(self.round_id)
            if not self._exited.wait(STOP_TIMEOUT_S):
                self._worker.close()
                self.mark_worker_exited(-15)
        self._tail_thread.join(timeout=STOP_TIMEOUT_S)
