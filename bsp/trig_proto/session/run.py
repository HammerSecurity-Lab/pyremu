# SPDX-LICENSE-IDENTIFIER: MIT
"""一次传输测试的运行期会话."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
import time

from bsp.trig_proto.session.broker import build_broker_config
from bsp.trig_proto.session.result_ops import SessionResultOps
from bsp.trig_proto.session.transport_ops import SessionTransportOps
from bsp.trig_proto.session.wait_ops import SessionWaitOps
from bsp.trig_proto.types import RunConfig, RunResult
from bsp.trig_proto.worker_pool import EndpointWorkerPool
from pyremu.proto_diff.broker import BrokerServer
from pyremu.proto_diff.shm_link import SharedFrameHub


class RunSession(
    SessionTransportOps,
    SessionWaitOps,
    SessionResultOps,
):
    """一次传输测试的运行期状态."""

    def __init__(
        self,
        config: RunConfig,
        worker_pool: EndpointWorkerPool | None = None,
    ) -> None:
        self.config = config
        self._worker_pool = worker_pool
        self._owns_hub = False
        if (
            config.transport.mode == "shared"
            and worker_pool is not None
            and worker_pool.is_usable
        ):
            self._hub = worker_pool.hub
        elif config.transport.mode == "shared":
            self._hub = SharedFrameHub.create()
            self._owns_hub = True
        else:
            self._hub = None
        self.socket_path = (
            None
            if self._hub is not None
            else config.paths.output / "broker.sock"
        )
        self.broker_log = config.paths.output / "broker.jsonl.gz"
        self.processes: dict[str, object] = {}
        self._log_connections: dict[str, object] = {}
        self.broker = BrokerServer(
            self._broker_config(),
            links=None if self._hub is None else self._hub.broker_links(),
        )
        self.started = time.monotonic()
        self.timed_out = False
        self._timeout_layer: str | None = None
        self._query_ports: dict[str, int] = {}
        self._result_images: dict[str, os.PathLike | Path] = {}
        self._result_work_dir: tempfile.TemporaryDirectory | None = None
        self._timings: dict[str, float] = {}

    def run(self) -> RunResult:
        t0 = time.perf_counter()
        try:
            self._start()
            self._timings["setup_ms"] = (time.perf_counter() - t0) * 1000.0
            wait_start = time.perf_counter()
            try:
                self._wait_test()
            finally:
                self._timings["wait_ms"] = (
                    (time.perf_counter() - wait_start) * 1000.0
                )
                stop_start = time.perf_counter()
                self._stop()
                self._timings["stop_ms"] = (
                    (time.perf_counter() - stop_start) * 1000.0
                )
        finally:
            self._finish_result_images()
        result = self._result()
        if result.is_crashed:
            self._record_crash(result)
        else:
            self._record_corpus(result)
        return result

    def _broker_config(self):
        return build_broker_config(
            self.config,
            self.socket_path,
            self.broker_log,
        )


__all__ = ["RunSession"]
