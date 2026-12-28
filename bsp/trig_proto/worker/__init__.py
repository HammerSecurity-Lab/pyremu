# SPDX-LICENSE-IDENTIFIER: MIT
"""共享传输的子进程入口与限时模糊测试的常驻端点 worker.

本包在 ``__init__`` 中先导入 pyremu.emulator, 使 spawn 启动的子进程按同一
顺序建立 pyremu 的模块依赖, 规避平台层与内存层之间的循环导入.
"""

from __future__ import annotations

from bsp.trig_proto.worker.entry import (
    run_endpoint_worker,
    run_shared_endpoint,
)
from bsp.trig_proto.worker.handle import EndpointWorker, WorkerRound
from bsp.trig_proto.worker.runtime import EndpointWorkerRuntime

__all__ = [
    "EndpointWorker",
    "EndpointWorkerRuntime",
    "WorkerRound",
    "run_endpoint_worker",
    "run_shared_endpoint",
]
