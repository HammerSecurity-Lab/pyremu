# SPDX-LICENSE-IDENTIFIER: MIT
"""共享内存端点子进程的创建."""

from __future__ import annotations

import multiprocessing
import os
from pathlib import Path
import threading

from bsp.trig_proto import launch
from bsp.trig_proto.prepare import build_endpoint_launch
from bsp.trig_proto.types import RunConfig
from bsp.trig_proto.worker import run_shared_endpoint
from pyremu.proto_diff.shm_link import SharedFrameHub
from pyremu.sock.tcp import allocate_port


def process_context():
    """单线程时使用 fork 复用模块与解释器状态, 否则使用 spawn."""
    methods = multiprocessing.get_all_start_methods()
    if "fork" in methods and threading.active_count() == 1:
        return multiprocessing.get_context("fork")
    return multiprocessing.get_context("spawn")


SharedEndpointHandles = tuple[multiprocessing.Process, object, object, int]


def spawn_shared_endpoint(
    config: RunConfig,
    hub: SharedFrameHub,
    role: str,
    result_image: os.PathLike | Path,
    trace_path: Path | None,
) -> SharedEndpointHandles:
    query_port = allocate_port()
    endpoint_launch = build_endpoint_launch(
        config,
        role,
        result_image,
        query_port,
        trace_path=trace_path,
    )
    context = process_context()
    read_conn, write_conn = context.Pipe(duplex=False)
    process = context.Process(
        target=run_shared_endpoint,
        args=(
            endpoint_launch,
            hub.endpoint_link(role),
            write_conn,
            config.transport.runner or launch.run_endpoint,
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
    return process, read_conn, stream, query_port


__all__ = [
    "process_context",
    "spawn_shared_endpoint",
]
