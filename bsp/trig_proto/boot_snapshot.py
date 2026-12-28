# SPDX-LICENSE-IDENTIFIER: MIT
"""端点启动快照的缓存键与 initramfs 入口解析."""

from __future__ import annotations

from dataclasses import asdict
import json
from pathlib import Path
from typing import ClassVar, TYPE_CHECKING

from bsp.trig_proto.consts import SNAPSHOT_STATE_VERSION
from bsp.trig_proto.initrd import read_initrd_init
from pyremu.basic_types import IntStrPair
from pyremu.crypto import sha256_hex
from pyremu.snapshot import VERSION
from pyremu.utils.file_ops import file_digest, file_signature
from pyremu.utils.parse_bin import parse_elf_entry

if TYPE_CHECKING:
    from bsp.trig_proto.launch import EndpointLaunch

FileCacheKey = tuple[str, tuple]
FileIdentity = IntStrPair
DigestCache = dict[FileCacheKey, str]
IdentityCache = dict[FileCacheKey, FileIdentity]


class SnapshotFileCache:
    """按文件签名缓存固件、内核与 initramfs 的摘要."""

    _digests: ClassVar[DigestCache] = {}
    _identities: ClassVar[IdentityCache] = {}

    @classmethod
    def digest(cls, path: Path) -> str:
        key = (str(path), file_signature(path))
        digest = cls._digests.get(key)
        if digest is None:
            digest = file_digest(path)
            cls._digests[key] = digest
        return digest

    @classmethod
    def initrd_identity(cls, initrd: Path) -> FileIdentity:
        key = (str(initrd), file_signature(initrd))
        identity = cls._identities.get(key)
        if identity is None:
            elf = read_initrd_init(initrd)
            identity = (parse_elf_entry(elf), sha256_hex(elf))
            cls._identities[key] = identity
        return identity

    @classmethod
    def loader_identity(cls, loader: Path) -> FileIdentity:
        key = (str(loader), file_signature(loader))
        identity = cls._identities.get(key)
        if identity is None:
            elf = loader.read_bytes()
            identity = (parse_elf_entry(elf), sha256_hex(elf))
            cls._identities[key] = identity
        return identity


def initrd_identity(initrd: Path) -> FileIdentity:
    """返回 initramfs 中 /init 的入口地址与 ELF 摘要."""
    return SnapshotFileCache.initrd_identity(initrd)


def loader_identity(loader: Path) -> FileIdentity:
    """返回 FreeBSD 端点装载器 ELF 的入口地址与摘要."""
    return SnapshotFileCache.loader_identity(loader)


def cache_key(launch: EndpointLaunch, init_digest: str) -> str:
    """计算端点启动快照的缓存键.

    使用通用装载器时, 载荷 ELF 与测试参数在结果盘中, 不参与快照状态,
    缓存键只保留平台配置与装载器自身.
    """
    endpoint = launch.endpoint
    if launch.image.payload_path is not None:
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
    image_data = {
        "os": launch.image.os,
        "platform": {
            "harts_num": launch.image.platform.harts_num,
            "ram_base": launch.image.platform.ram.base_addr,
            "ram_size": launch.image.platform.ram.size,
            "reserved": [
                [request.base, request.size, request.name, request.purpose]
                for request in launch.image.platform.reserved_memory or ()
            ],
        },
        "bootargs": launch.image.bootargs,
        "firmware": SnapshotFileCache.digest(launch.image.firmware_path),
        "kernel": SnapshotFileCache.digest(launch.image.kernel_path),
        "init": init_digest,
    }
    if launch.image.disk_image_path is not None:
        image_data["disk"] = SnapshotFileCache.digest(
            launch.image.disk_image_path
        )
    payload = {
        "version": VERSION,
        "state_version": SNAPSHOT_STATE_VERSION,
        "role": endpoint.role,
        "protocol": (
            launch.protocol if launch.image.payload_path is None else None
        ),
        "image": image_data,
        "endpoint": endpoint_data,
        # 结果盘路径不参与快照状态; 盘内容在恢复后由装载器读取.
        "result_image": launch.result_image is not None,
    }
    raw = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return sha256_hex(raw)


__all__ = [
    "cache_key",
    "initrd_identity",
    "loader_identity",
    "read_initrd_init",
]
