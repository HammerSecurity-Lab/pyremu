# SPDX-LICENSE-IDENTIFIER: MIT
"""快照平台配置与设备布局的校验指纹."""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any, TYPE_CHECKING

from pyremu.basic_types import AddrRange
from pyremu.snapshot.errors import SnapshotError

if TYPE_CHECKING:
    from pyremu.emulator import Emulator


@dataclass(init=False)
class DeviceFingerprint(AddrRange):
    """设备布局中用于校验的一项."""

    kind: str

    def __init__(self, base_addr: int, size: int, kind: str) -> None:
        super().__init__(base_addr, size)
        self.kind = kind

    def to_dict(self) -> dict:
        return {
            "base": self.base_addr,
            "size": self.size,
            "kind": self.kind,
        }


@dataclass(frozen=True)
class PlatformDifference:
    """平台配置或设备布局中的一项差异."""

    path: str
    saved: str
    current: str


class SnapshotPlatformMismatchError(SnapshotError):
    """快照平台配置或设备布局与当前模拟器不一致."""

    def __init__(self, differences: tuple[PlatformDifference, ...]) -> None:
        self.differences = differences
        super().__init__("快照平台配置与当前模拟器不一致")


@dataclass(frozen=True)
class PlatformFingerprint:
    """快照兼容性校验所需的平台配置与实际设备布局."""

    config: dict
    devices: tuple[DeviceFingerprint, ...]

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
        if config.get("disk_image") is not None:
            config["disk_image"] = "disk"
        return cls(config, devices)

    def to_dict(self) -> dict:
        return {
            "config": self.config,
            "devices": [item.to_dict() for item in self.devices],
        }


def describe_platform_differences(
    path: str,
    saved: Any,
    current: Any,
) -> list[PlatformDifference]:
    """列出两份平台信息在指定路径上的差异."""
    if isinstance(saved, dict) and isinstance(current, dict):
        return _describe_dict(path, saved, current)
    if isinstance(saved, list) and isinstance(current, list):
        return _describe_list(path, saved, current)
    if saved == current:
        return []
    return [
        PlatformDifference(
            path,
            _format_value(saved),
            _format_value(current),
        )
    ]


def _describe_dict(
    path: str,
    saved: dict,
    current: dict,
) -> list[PlatformDifference]:
    diffs: list[PlatformDifference] = []
    for key in sorted(set(saved) | set(current)):
        child = f"{path}.{key}"
        if key not in saved:
            value = _format_value(current[key])
            diffs.append(PlatformDifference(child, "缺失", value))
        elif key not in current:
            value = _format_value(saved[key])
            diffs.append(PlatformDifference(child, value, "缺失"))
        else:
            diffs.extend(
                describe_platform_differences(child, saved[key], current[key])
            )
    return diffs


def _describe_list(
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
            describe_platform_differences(
                f"{path}[{index}]",
                left,
                right,
            )
        )
    return diffs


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
    "describe_platform_differences",
]
