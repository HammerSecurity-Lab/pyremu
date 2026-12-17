# SPDX-LICENSE-IDENTIFIER: MIT
"""端点启动快照的缓存键与 initramfs 入口解析."""

from __future__ import annotations

from dataclasses import asdict
import hashlib
import json
from pathlib import Path
from typing import ClassVar, TYPE_CHECKING

from bsp.trig_proto.consts import SNAPSHOT_STATE_VERSION
from bsp.trig_proto.initrd import read_initrd_init
from pyremu.snapshot import VERSION
from pyremu.utils.file_ops import file_digest, file_signature
from pyremu.utils.parse_bin import parse_elf_entry

if TYPE_CHECKING:
    from bsp.trig_proto.launch import EndpointLaunch


class SnapshotFileCache:
    """按文件签名缓存固件、内核与 initramfs 的摘要."""

    _digests: ClassVar[dict[tuple[str, tuple], str]] = {}
    _identities: ClassVar[dict[tuple[str, tuple], tuple[int, str]]] = {}

    @classmethod
    def digest(cls, path: Path) -> str:
        key = (str(path), file_signature(path))
        digest = cls._digests.get(key)
        if digest is None:
            digest = file_digest(path)
            cls._digests[key] = digest
        return digest

    @classmethod
    def initrd_identity(cls, initrd: Path) -> tuple[int, str]:
        key = (str(initrd), file_signature(initrd))
        identity = cls._identities.get(key)
        if identity is None:
            elf = read_initrd_init(initrd)
            identity = (parse_elf_entry(elf), hashlib.sha256(elf).hexdigest())
            cls._identities[key] = identity
        return identity


def initrd_identity(initrd: Path) -> tuple[int, str]:
    """返回 initramfs 中 /init 的入口地址与 ELF 摘要."""
    return SnapshotFileCache.initrd_identity(initrd)


def cache_key(launch: EndpointLaunch, init_digest: str) -> str:
    """计算端点启动快照的缓存键.

    使用通用装载器时, 载荷 ELF 与测试参数在结果盘中, 不参与快照状态,
    缓存键只保留平台配置与装载器自身.
    """
    endpoint = launch.endpoint
    if launch.image.payload is not None:
        endpoint_data: dict = {
            "role": endpoint.role,
            "base": endpoint.base,
            "irq": endpoint.irq,
            "mac": endpoint.mac.hex(),
            "serial_base": endpoint.serial_base,
            "spi_base": endpoint.spi_base,
        }
    else:
        endpoint_data = asdict(endpoint)
        endpoint_data["mac"] = endpoint.mac.hex()
        endpoint_data["peer_mac"] = endpoint.peer_mac.hex()
    payload = {
        "version": VERSION,
        "state_version": SNAPSHOT_STATE_VERSION,
        "role": endpoint.role,
        "protocol": launch.protocol if launch.image.payload is None else None,
        "image": {
            "os": launch.image.os,
            "ram_mb": launch.image.ram_mb,
            "bootargs": launch.image.bootargs,
            "firmware": SnapshotFileCache.digest(launch.image.firmware),
            "kernel": SnapshotFileCache.digest(launch.image.kernel),
            "init": init_digest,
        },
        "endpoint": endpoint_data,
        # 结果盘路径不参与快照状态; 盘内容在恢复后由装载器读取.
        "result_image": launch.result_image is not None,
    }
    raw = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


__all__ = ["cache_key", "initrd_identity", "read_initrd_init"]
