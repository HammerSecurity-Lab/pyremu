# SPDX-LICENSE-IDENTIFIER: MIT
"""协议测试端点的结果盘、启动描述与启动快照准备."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import struct
import tempfile

from bsp.trig_proto import launch
from bsp.trig_proto.config import protocol_endpoints
from bsp.trig_proto.consts import (
    DISK_IMAGE_SIZE,
    LOADER_CONFIG_OFFSET,
    LOADER_HEADER_SIZE,
    LOADER_MAX_PAYLOAD,
    LOADER_PAYLOAD_OFFSET,
    LOADER_VERSION,
    ROLES,
    WORK_DIR_PREFIX,
)
from bsp.trig_proto.types import EndpointImage, RunConfig
from pyremu.peripheral.consts import VIRTIO_BLK_SECTOR_SIZE
from pyremu.utils.math import align_up


def result_disk_paths(config: RunConfig) -> dict[str, Path]:
    base = config.paths.output / "results"
    return {role: base / f"{role}.bin" for role in ROLES}


def write_loader_payload(stream, payload: Path) -> None:
    data = payload.read_bytes()
    if not data or len(data) > LOADER_MAX_PAYLOAD:
        raise ValueError(f"载荷 ELF 大小非法: {payload}")
    header = struct.pack(
        "<8sIIQ",
        b"PROTOINI",
        LOADER_VERSION,
        LOADER_HEADER_SIZE,
        len(data),
    )
    header = header.ljust(LOADER_HEADER_SIZE, b"\x00")
    stream.seek(LOADER_CONFIG_OFFSET)
    stream.write(header)
    stream.seek(LOADER_PAYLOAD_OFFSET)
    stream.write(data)


def _write_result_disk(
    config: RunConfig,
    image: EndpointImage,
    path: Path,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as stream:
        if image.payload_path is not None:
            stream.truncate(DISK_IMAGE_SIZE)
            write_loader_payload(stream, image.payload_path)
            return
        stream.truncate(
            max(
                VIRTIO_BLK_SECTOR_SIZE,
                align_up(
                    config.transport.payload_bytes, VIRTIO_BLK_SECTOR_SIZE
                ),
            )
        )


def prepare_endpoint_disks(
    config: RunConfig,
    paths: dict[str, Path] | None = None,
) -> dict[str, Path]:
    if paths is None:
        paths = result_disk_paths(config)
    for role in ROLES:
        image = (
            config.deployment.sender
            if role == "tx"
            else config.deployment.receiver
        )
        _write_result_disk(config, image, paths[role])
    return paths


def build_endpoint_launch(
    config: RunConfig,
    role: str,
    result_image: Path,
    query_port: int = 0,
    trace_path: Path | None = None,
) -> launch.EndpointLaunch:
    endpoint = next(
        item
        for item in protocol_endpoints(
            config.transport.protocol,
            config.transport.payload_bytes,
            config.transport.addressing,
        )
        if item.role == role
    )
    image = (
        config.deployment.sender if role == "tx" else config.deployment.receiver
    )
    endpoint_launch = launch.EndpointLaunch(
        image=image,
        endpoint=endpoint,
        timeout_s=config.timeouts.timeout_s,
        protocol=config.transport.protocol,
        query_port=query_port,
        result_image=result_image,
        snapshot_dir=config.paths.snapshot_dir,
        trace_path=trace_path,
    )
    target = launch.snapshot_target(endpoint_launch)
    if target is None:
        return endpoint_launch
    return replace(
        endpoint_launch,
        snapshot_path=target[0],
        snapshot_init_entry=target[1],
    )


def prepare_snapshots(config: RunConfig) -> bool:
    """依次准备收发端点在 /init 入口的启动快照."""
    timeout_s = (
        config.timeouts.ready_timeout_s
        if config.timeouts.ready_timeout_s > 0
        else config.timeouts.timeout_s
    )
    with tempfile.TemporaryDirectory(prefix=WORK_DIR_PREFIX) as work_dir:
        base = Path(work_dir)
        paths = prepare_endpoint_disks(
            config,
            {role: base / f"{role}.bin" for role in ROLES},
        )
        for role in ROLES:
            endpoint_launch = build_endpoint_launch(config, role, paths[role])
            if not launch.prepare_snapshot(endpoint_launch, timeout_s):
                return False
    return True


__all__ = [
    "build_endpoint_launch",
    "prepare_endpoint_disks",
    "prepare_snapshots",
    "result_disk_paths",
    "write_loader_payload",
]
