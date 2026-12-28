# SPDX-LICENSE-IDENTIFIER: MIT
"""共享传输与常驻端点 worker 的子进程入口."""

from __future__ import annotations

from collections.abc import Callable
import os
import sys

from bsp.trig_proto import launch
from bsp.trig_proto.worker.runtime import EndpointWorkerRuntime
from pyremu.proto_diff.shm_link import SharedNetLink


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


__all__ = ["run_endpoint_worker", "run_shared_endpoint"]
