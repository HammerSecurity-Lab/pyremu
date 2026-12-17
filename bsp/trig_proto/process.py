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
        self._marker = _complete_marker(role, total_bytes)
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
        if any(marker in text for marker in CRASH_MARKERS):
            return True
        if text.lstrip().startswith("sbi_trap_error"):
            return True
        return "Call Trace:" in text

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
        process = _spawn(command)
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
        _wait_process(self._process, None)
        self._exited.set()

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
            marker.wait(min(remaining, 0.05))
        return True

    def wait_exit(self, timeout_s: float) -> bool:
        return self._exited.wait(timeout_s)

    @property
    def returncode(self) -> int | None:
        return _returncode(self._process)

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

    def stop(self) -> None:
        if _is_running(self._process):
            self._process.terminate()
            self._reader.join(timeout=STOP_TIMEOUT_S)
            if self._reader.is_alive():
                self._process.kill()
        self._reader.join(timeout=STOP_TIMEOUT_S)


def _complete_marker(role: str, total_bytes: int) -> str:
    if role == "tx":
        return f"TX bytes={total_bytes}"
    return f"RX bytes={total_bytes} verify=ok"


def _spawn(command: list[str]) -> subprocess.Popen:
    return subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        bufsize=0,
        cwd=REPO_ROOT,
    )


def _is_running(
    process: subprocess.Popen | multiprocessing.Process,
) -> bool:
    if isinstance(process, subprocess.Popen):
        return process.poll() is None
    return process.is_alive()


def _wait_process(
    process: subprocess.Popen | multiprocessing.Process,
    timeout: float | None,
) -> None:
    if isinstance(process, subprocess.Popen):
        process.wait(timeout=timeout)
        return
    process.join(timeout)
    if timeout is not None and process.is_alive():
        raise subprocess.TimeoutExpired(process, timeout)


def _returncode(
    process: subprocess.Popen | multiprocessing.Process,
) -> int | None:
    if isinstance(process, subprocess.Popen):
        return process.returncode
    return process.exitcode
