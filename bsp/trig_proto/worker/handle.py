# SPDX-LICENSE-IDENTIFIER: MIT
"""父进程侧的常驻端点 worker 句柄与轮次监视器."""

from __future__ import annotations

from pathlib import Path
import threading
import time

from bsp.trig_proto import launch
from bsp.trig_proto.consts import STOP_TIMEOUT_S
from bsp.trig_proto.process import EndpointOutputState
from bsp.trig_proto.worker.entry import run_endpoint_worker
from pyremu.basic_types import Counter
from pyremu.proto_diff.shm_link import SharedNetLink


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
        self._round_ids = Counter(1)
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
        round_id = self._round_ids()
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
        timings: dict | None = None,
    ) -> None:
        with self._round_lock:
            current = self._current_round
            if current is None or current.round_id != round_id:
                return
            current.finish_round(returncode, timings)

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
                timings = message[3] if len(message) > 3 else None
                self._finish_round(
                    message[1],
                    int(message[2]),
                    timings if isinstance(timings, dict) else None,
                )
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
        self._timings: dict[str, float] = {}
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
                time.sleep(0.002)

    def _tail_next(self, stream) -> bool:
        line = stream.readline()
        if line:
            self._output.feed_line(line.decode("utf-8", errors="replace"))
            return True
        if self._done.is_set():
            return False
        time.sleep(0.002)
        return True

    def finish_round(
        self,
        returncode: int,
        timings: dict | None = None,
    ) -> None:
        self._returncode = returncode
        if timings is not None:
            self._timings = {
                str(key): float(value)
                for key, value in timings.items()
                if isinstance(value, (int, float))
            }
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

    @property
    def timings(self) -> dict[str, float]:
        return dict(self._timings)

    def stop(self) -> None:
        if not self._exited.is_set():
            self._worker.request_stop(self.round_id)
            if not self._exited.wait(STOP_TIMEOUT_S):
                self._worker.close()
                self.mark_worker_exited(-15)
        self._tail_thread.join(timeout=STOP_TIMEOUT_S)


__all__ = ["EndpointWorker", "WorkerRound"]
