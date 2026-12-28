# SPDX-LICENSE-IDENTIFIER: MIT
"""快照平台配置与设备布局的校验指纹."""

from __future__ import annotations

from contextlib import suppress
from dataclasses import dataclass
import json
from typing import Any, TYPE_CHECKING

from pyremu.basic_types.exceptions import (
    SnapshotPlatformMismatchError,
)
from pyremu.platform import PlatformConfig

if TYPE_CHECKING:
    from pyremu.emulator import Emulator


def _normalize_disk_paths(config: dict) -> None:
    """把配置中全部磁盘映像路径替换为占位符."""
    if config.get("disk_image") is not None:
        config["disk_image"] = "disk"
    periph = config.get("periph")
    if not isinstance(periph, dict):
        return
    blocks = periph.get("extra_virtio_blks")
    if isinstance(blocks, list):
        for item in blocks:
            if isinstance(item, dict) and item.get("image"):
                item["image"] = "disk"


@dataclass(frozen=True, slots=True)
class DeviceFingerprint:
    """设备布局中用于校验的一项."""

    base_addr: int
    size: int
    kind: str

    def to_dict(self) -> dict:
        return {
            "base": self.base_addr,
            "size": self.size,
            "kind": self.kind,
        }


@dataclass(frozen=True, slots=True)
class PlatformDifference:
    """平台配置或设备布局中的一项差异."""

    path: str
    saved: str
    current: str


DeviceFingerprints = tuple[DeviceFingerprint, ...]


@dataclass(frozen=True, slots=True)
class PlatformFingerprint:
    """快照兼容性校验所需的平台配置与实际设备布局."""

    config: dict
    devices: DeviceFingerprints

    @classmethod
    def capture(cls, emu: Emulator) -> PlatformFingerprint:
        devices = tuple(
            DeviceFingerprint(
                int(base), int(device.size), type(device).__name__
            )
            for base, device in emu.bus.device_entries()
        )
        config = emu.config.to_dict()
        # 磁盘路径不属于快照状态: 恢复时由当前配置打开镜像, 设备状态只比较布局.
        _normalize_disk_paths(config)
        return cls(config, devices)

    def to_dict(self) -> dict:
        return {
            "config": self.config,
            "devices": [item.to_dict() for item in self.devices],
        }

    @staticmethod
    def canonicalize_saved(saved: dict) -> dict:
        """按当前 PlatformConfig 字段把旧快照保存的配置补齐默认值."""
        config = saved.get("config")
        if not isinstance(config, dict):
            return saved
        normalized: dict | None = None
        with suppress(ValueError, TypeError, KeyError):
            normalized = PlatformConfig.from_dict(config).to_dict()
            _normalize_disk_paths(normalized)
        if normalized is None:
            return saved
        return {**saved, "config": normalized}

    @classmethod
    def describe_differences(
        cls,
        path: str,
        saved: Any,
        current: Any,
    ) -> list[PlatformDifference]:
        """列出两份平台信息在指定路径上的差异."""
        if isinstance(saved, dict) and isinstance(current, dict):
            return cls._describe_dict(path, saved, current)
        if isinstance(saved, list) and isinstance(current, list):
            return cls._describe_list(path, saved, current)
        if saved == current:
            return []
        return [
            PlatformDifference(
                path,
                cls._format_value(saved),
                cls._format_value(current),
            )
        ]

    @classmethod
    def _describe_dict(
        cls,
        path: str,
        saved: dict,
        current: dict,
    ) -> list[PlatformDifference]:
        diffs: list[PlatformDifference] = []
        for key in sorted(set(saved) | set(current)):
            child = f"{path}.{key}"
            if key not in saved:
                value = cls._format_value(current[key])
                diffs.append(PlatformDifference(child, "缺失", value))
            elif key not in current:
                value = cls._format_value(saved[key])
                diffs.append(PlatformDifference(child, value, "缺失"))
            else:
                diffs.extend(
                    cls.describe_differences(child, saved[key], current[key])
                )
        return diffs

    @classmethod
    def _describe_list(
        cls,
        path: str,
        saved: list,
        current: list,
    ) -> list[PlatformDifference]:
        if len(saved) != len(current):
            return [
                PlatformDifference(
                    path,
                    f"{len(saved)} 项",
                    f"{len(current)} 项",
                )
            ]
        diffs: list[PlatformDifference] = []
        for index, (left, right) in enumerate(zip(saved, current)):
            diffs.extend(
                cls.describe_differences(
                    f"{path}[{index}]",
                    left,
                    right,
                )
            )
        return diffs

    @staticmethod
    def _format_value(value: Any) -> str:
        """把差异取值格式化为表格单元文本."""
        if value is None or isinstance(value, (int, float, bool, str)):
            return repr(value)
        return json.dumps(value, ensure_ascii=False, sort_keys=True)


__all__ = [
    "DeviceFingerprint",
    "PlatformDifference",
    "PlatformFingerprint",
    "SnapshotPlatformMismatchError",
]
