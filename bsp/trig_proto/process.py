# SPDX-LICENSE-IDENTIFIER: MIT
"""传输测试的端点子进程: 日志读取、就绪/完成事件与收尾."""

from __future__ import annotations

import multiprocessing
from pathlib import Path
import subprocess
import threading
import time

from bsp.trig_proto.consts import (
    CRASH_MARKERS,
    READY_MARKER,
    REPO_ROOT,
    STOP_TIMEOUT_S,
)
from bsp.trig_proto.crash import parse_crash
from bsp.trig_proto.types import CrashInfo


class EndpointOutputState:
    """从端点控制台行提取就绪、完成与崩溃状态."""

    def __init__(self, role: str, total_bytes: int) -> None:
        self.role = role
        self._marker = f"{role.upper()} bytes={total_bytes}"
        self.ready_event = threading.Event()
        self.complete_event = threading.Event()
        self._crash: CrashInfo | None = None
        self._output_lines: list[str] = []

    def feed_line(self, text: str) -> None:
        self._output_lines.append(text)
        if len(self._output_lines) > 2048:
            del self._output_lines[0]
        if READY_MARKER[self.role] in text:
            self.ready_event.set()
        if self._marker in text:
            self.complete_event.set()
        if self._is_crash_candidate(text):
            self.refresh_crash()

    @staticmethod
    def _is_crash_candidate(text: str) -> bool:
        lowered = text.lower()
        if any(marker in lowered for marker in CRASH_MARKERS):
            return True
        if lowered.lstrip().startswith("sbi_trap_error"):
            return True
        return "call trace:" in lowered

    def refresh_crash(self) -> None:
        info = parse_crash("".join(self._output_lines))
        if info.is_crash:
            self._crash = info

    @property
    def is_ready(self) -> bool:
        return self.ready_event.is_set()

    @property
    def is_complete(self) -> bool:
        return self.complete_event.is_set()

    @property
    def crash_info(self) -> CrashInfo | None:
        return self._crash


class EndpointProcess:
    """一个端点进程; 输出由读取线程写入日志并置位就绪与完成事件."""

    def __init__(
        self,
        role: str,
        process: subprocess.Popen | multiprocessing.Process,
        stream,
        log_path: Path,
        total_bytes: int,
    ) -> None:
        self.role = role
        self.log_path = log_path
        self._process = process
        self._stream = stream
        self._output = EndpointOutputState(role, total_bytes)
        self._exited = threading.Event()
        self._reader = threading.Thread(
            target=self._read_output,
            name=f"endpoint-{role}-reader",
            daemon=True,
        )
        self._reader.start()

    @classmethod
    def from_command(
        cls,
        role: str,
        command: list[str],
        log_path: Path,
        total_bytes: int,
    ) -> EndpointProcess:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
            cwd=REPO_ROOT,
        )
        return cls(role, process, process.stdout, log_path, total_bytes)

    @classmethod
    def from_shared(
        cls,
        role: str,
        process: multiprocessing.Process,
        stream,
        log_path: Path,
        total_bytes: int,
    ) -> EndpointProcess:
        return cls(role, process, stream, log_path, total_bytes)

    def _read_output(self) -> None:
        with self.log_path.open("wb") as stream:
            for line in iter(self._stream.readline, b""):
                stream.write(line)
                stream.flush()
                text = line.decode("utf-8", errors="replace")
                self._output.feed_line(text)
        self._stream.close()
        self._output.refresh_crash()
        self._wait_process()
        self._exited.set()

    def _wait_process(self) -> None:
        if isinstance(self._process, subprocess.Popen):
            self._process.wait()
        else:
            self._process.join()

    def wait_ready(self, timeout_s: float) -> bool:
        return self._wait_marker(self._output.ready_event, timeout_s)

    def wait_complete(self, timeout_s: float) -> bool:
        return self._wait_marker(self._output.complete_event, timeout_s)

    def _wait_marker(self, marker: threading.Event, timeout_s: float) -> bool:
        """等待标记; 进程提前退出或内核崩溃时立即返回 False."""
        deadline = time.monotonic() + timeout_s
        while not marker.is_set():
            if self._exited.is_set() or self._output.crash_info is not None:
                return False
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            marker.wait(min(remaining, 0.005))
        return True

    def wait_exit(self, timeout_s: float) -> bool:
        return self._exited.wait(timeout_s)

    @property
    def returncode(self) -> int | None:
        if isinstance(self._process, subprocess.Popen):
            return self._process.returncode
        return self._process.exitcode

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
    def crash_info(self) -> CrashInfo | None:
        return self._output.crash_info

    @property
    def timings(self) -> dict[str, float]:
        return {}

    def stop(self) -> None:
        if self._is_running():
            self._process.terminate()
            self._reader.join(timeout=STOP_TIMEOUT_S)
            if self._reader.is_alive():
                self._process.kill()
        self._reader.join(timeout=STOP_TIMEOUT_S)

    def _is_running(self) -> bool:
        if isinstance(self._process, subprocess.Popen):
            return self._process.poll() is None
        return self._process.is_alive()
