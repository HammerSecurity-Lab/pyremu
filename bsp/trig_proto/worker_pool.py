# SPDX-LICENSE-IDENTIFIER: MIT
"""限时模糊测试期间跨轮复用的常驻端点 worker 集合."""

from __future__ import annotations

from dataclasses import replace
import multiprocessing
from pathlib import Path
import tempfile

from bsp.trig_proto.consts import ROLES, WORK_DIR_PREFIX
from bsp.trig_proto.prepare import (
    build_endpoint_launch,
    prepare_endpoint_disks,
)
from bsp.trig_proto.types import EndpointLaunch, RunConfig
from bsp.trig_proto.worker import EndpointWorker
from pyremu.proto_diff.shm_link import SharedFrameHub
from pyremu.sock.tcp import allocate_port


def _worker_process_context():
    methods = multiprocessing.get_all_start_methods()
    return multiprocessing.get_context("fork" if "fork" in methods else "spawn")


class EndpointWorkerPool:
    """限时模糊测试期间跨轮复用的常驻端点 worker 集合."""

    def __init__(self, config: RunConfig) -> None:
        self._config = config
        self._workers: dict[str, EndpointWorker] = {}
        self._launches: dict[str, EndpointLaunch] = {}
        self._query_ports: dict[str, int] = {}
        self._result_images: dict[str, Path] = {}
        self._work_dir: tempfile.TemporaryDirectory | None = None
        self._hub: SharedFrameHub | None = None
        self._is_usable = False
        self._context = _worker_process_context()
        self._prepare_launches()

    def _prepare_launches(self) -> None:
        if self._config.transport.mode != "shared":
            return
        if self._config.transport.runner is not None:
            return
        if not self._resolve_launches():
            return
        self._hub = SharedFrameHub.create()
        self._is_usable = True
        self._start_workers()

    def _resolve_launches(self) -> bool:
        work_dir = tempfile.TemporaryDirectory(prefix=WORK_DIR_PREFIX)
        base = Path(work_dir.name)
        result_images = {role: base / f"{role}.bin" for role in ROLES}
        launches: dict[str, EndpointLaunch] = {}
        query_ports: dict[str, int] = {}
        for role in ROLES:
            endpoint_launch = build_endpoint_launch(
                self._config,
                role,
                result_images[role],
                0,
            )
            snapshot_path = endpoint_launch.snapshot_path
            if snapshot_path is None or not snapshot_path.is_file():
                work_dir.cleanup()
                return False
            query_port = allocate_port()
            launches[role] = replace(
                endpoint_launch,
                query_port=query_port,
            )
            query_ports[role] = query_port
        try:
            prepare_endpoint_disks(self._config, result_images)
        except BaseException:
            work_dir.cleanup()
            raise
        self._work_dir = work_dir
        self._launches = launches
        self._query_ports = query_ports
        self._result_images = result_images
        return True

    def _start_workers(self) -> None:
        if self._hub is None:
            return
        workers = {
            role: EndpointWorker(
                role,
                self._launches[role],
                self._hub.endpoint_link(role),
                self._config.transport.payload_bytes,
                self._context,
            )
            for role in ROLES
        }
        for worker in workers.values():
            worker.start_process()
        for worker in workers.values():
            worker.start_monitor()
        self._workers = workers

    @property
    def is_usable(self) -> bool:
        return self._is_usable

    @property
    def query_ports(self) -> dict[str, int]:
        return dict(self._query_ports)

    @property
    def hub(self) -> SharedFrameHub | None:
        return self._hub

    @property
    def result_images(self) -> dict[str, Path]:
        return dict(self._result_images)

    def reset_links(self) -> None:
        if self._hub is not None:
            self._hub.reset()

    def prepare_results(self) -> dict[str, Path]:
        prepare_endpoint_disks(self._config, self._result_images)
        return dict(self._result_images)

    def start_round(
        self,
        role: str,
        log_path: Path,
        timeout_s: float,
        trace_path: Path | None = None,
    ):
        worker = self._workers[role]
        if not worker.is_alive:
            raise RuntimeError(
                f"端点 worker 已退出: role={role}, fatal={worker.fatal_message}"
            )
        return worker.start_round(log_path, timeout_s, trace_path)

    def close(self) -> None:
        for worker in self._workers.values():
            worker.close()
        self._workers.clear()
        if self._hub is not None:
            self._hub.close()
            self._hub.unlink()
            self._hub = None
        if self._work_dir is not None:
            self._work_dir.cleanup()
            self._work_dir = None
        self._result_images.clear()


__all__ = ["EndpointWorkerPool"]
