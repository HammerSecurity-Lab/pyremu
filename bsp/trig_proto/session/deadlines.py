# SPDX-LICENSE-IDENTIFIER: MIT
"""端点就绪、空闲与总时限的判定函数."""

from __future__ import annotations

import time

from bsp.trig_proto.consts import COMPLETION_IDLE_GRACE_S
from bsp.trig_proto.process import EndpointProcess
from bsp.trig_proto.types import TimeoutConfig

ReadyDeadline = tuple[float, str]
DeadlinePair = tuple[float | None, float | None]
EndpointProcesses = tuple[EndpointProcess, ...]


def ready_deadline(
    started: float,
    timeouts: TimeoutConfig,
    total_deadline: float,
) -> ReadyDeadline:
    if timeouts.ready_timeout_s <= 0:
        return total_deadline, "total"
    deadline = started + timeouts.ready_timeout_s
    if deadline < total_deadline:
        return deadline, "ready"
    return total_deadline, "total"


def reset_deadlines(
    idle_timeout: float,
    total_deadline: float,
    completion_deadline: float | None,
    now: float,
) -> DeadlinePair:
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


def completion_deadline(
    processes: EndpointProcesses,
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


def is_idle_expired(
    idle_deadline: float | None,
    completion_deadline: float | None,
    now: float,
) -> bool:
    if idle_deadline is not None and now >= idle_deadline:
        return True
    return completion_deadline is not None and now >= completion_deadline


def wait_all(waits, deadline: float) -> bool:
    for wait in waits:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not wait(remaining):
            return False
    return True


__all__ = [
    "COMPLETION_IDLE_GRACE_S",
    "completion_deadline",
    "is_idle_expired",
    "ready_deadline",
    "reset_deadlines",
    "wait_all",
]
