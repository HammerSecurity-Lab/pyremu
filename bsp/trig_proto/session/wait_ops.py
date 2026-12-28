# SPDX-LICENSE-IDENTIFIER: MIT
"""RunSession 的端点就绪、空闲与总时限等待操作."""

from __future__ import annotations

import os
import time

from bsp.trig_proto.session.deadlines import (
    completion_deadline,
    is_idle_expired,
    ready_deadline,
    reset_deadlines,
    wait_all,
)

ProgressItem = tuple[str, int, int]


class SessionWaitOps:
    """端点状态等待与超时层级记录的混入类."""

    def _wait_test(self) -> bool:
        processes = tuple(self.processes.values())
        total_deadline = self.started + self.config.timeouts.timeout_s
        deadline, ready_layer = ready_deadline(
            self.started,
            self.config.timeouts,
            total_deadline,
        )
        if not self._wait_ready_all(processes, deadline):
            if not self._has_crash(processes) and time.monotonic() >= deadline:
                self._mark_timeout(ready_layer)
            return False
        if not self._wait_completion(total_deadline):
            return False
        if not self._wait_exit_all(
            processes, total_deadline
        ) or not self._wait_broker_drain(total_deadline):
            if (
                not self._has_crash(processes)
                and time.monotonic() >= total_deadline
            ):
                self._mark_timeout("total")
            return False
        return True

    @staticmethod
    def _has_crash(processes) -> bool:
        return any(
            getattr(process, "crash_info", None) is not None
            for process in processes
        )

    def _wait_ready_all(self, processes, deadline: float) -> bool:
        if not processes:
            return True
        if any(
            not hasattr(process, "is_ready")
            or not hasattr(process, "is_exited")
            for process in processes
        ):
            return wait_all(
                [process.wait_ready for process in processes],
                deadline,
            )
        while True:
            if self._has_crash(processes):
                return False
            if all(process.is_ready for process in processes):
                return True
            if any(
                process.is_exited and not process.is_ready
                for process in processes
            ):
                return False
            now = time.monotonic()
            if now >= deadline:
                return False
            time.sleep(min(0.005, max(deadline - now, 0.001)))

    def _wait_exit_all(self, processes, deadline: float) -> bool:
        if not processes:
            return True
        if any(not hasattr(process, "is_exited") for process in processes):
            return wait_all(
                [process.wait_exit for process in processes],
                deadline,
            )
        while True:
            if self._has_crash(processes):
                return False
            if all(process.is_exited for process in processes):
                return True
            now = time.monotonic()
            if now >= deadline:
                return False
            time.sleep(min(0.005, max(deadline - now, 0.001)))

    def _wait_broker_drain(self, deadline: float) -> bool:
        broker = getattr(self, "broker", None)
        if broker is None or not hasattr(broker, "pending_state"):
            return True
        while True:
            state = broker.pending_state()
            if state["is_drained"]:
                return True
            now = time.monotonic()
            if now >= deadline:
                return False
            time.sleep(min(0.005, max(deadline - now, 0.001)))

    def _wait_completion(self, total_deadline: float) -> bool:
        processes = tuple(self.processes.values())
        idle_timeout = self.config.timeouts.idle_timeout_s
        state = self._broker_state()
        progress = self._progress_state()
        idle_deadline = (
            time.monotonic() + idle_timeout if idle_timeout > 0 else None
        )
        if idle_deadline is not None:
            idle_deadline = min(idle_deadline, total_deadline)
        deadline: float | None = None
        while True:
            if self._has_crash(processes):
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
            deadline = completion_deadline(
                processes,
                deadline,
                now,
                total_deadline,
                idle_timeout,
            )
            state = self._broker_state()
            next_wake_ms = state["next_wake_ms"]
            has_scheduled = (
                next_wake_ms is not None
                and next_wake_ms > time.monotonic_ns() // 1_000_000
            )
            current = self._progress_state()
            if current != progress:
                progress = current
                idle_deadline, deadline = reset_deadlines(
                    idle_timeout,
                    total_deadline,
                    deadline,
                    now,
                )
            if not has_scheduled and is_idle_expired(
                idle_deadline, deadline, now
            ):
                self._mark_timeout("idle")
                return False
            wake_deadline = min(
                total_deadline,
                idle_deadline or total_deadline,
                deadline or total_deadline,
            )
            time.sleep(min(0.005, max(wake_deadline - now, 0.001)))

    def _broker_state(self) -> dict:
        broker = getattr(self, "broker", None)
        if broker is None or not hasattr(broker, "pending_state"):
            return {
                "pending_incoming": 0,
                "in_flight": 0,
                "queued_bytes": 0,
                "next_wake_ms": None,
                "is_drained": True,
            }
        return broker.pending_state()

    def _progress_state(self) -> tuple:
        """返回判断本轮是否推进的状态: 结果写入与端点完成标记."""
        return (
            self._result_progress(),
            tuple(
                bool(process.is_complete)
                for process in self.processes.values()
            ),
        )

    def _result_progress(self) -> tuple:
        progress: list[ProgressItem] = []
        for role, path in sorted(self._result_images.items()):
            try:
                info = os.stat(path)
            except OSError:
                continue
            progress.append((role, info.st_mtime_ns, info.st_size))
        return tuple(progress)

    def _mark_timeout(self, layer: str) -> None:
        self.timed_out = True
        self._timeout_layer = layer


__all__ = ["SessionWaitOps"]
