# SPDX-LICENSE-IDENTIFIER: MIT
"""hart、设备与运行期状态的快照捕获与恢复."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, TYPE_CHECKING

from pyremu.basic_types import DictValues
from pyremu.basic_types.exceptions import SnapshotError
from pyremu.utils.wrapper import raise_as

if TYPE_CHECKING:
    from pyremu.emulator import Emulator


@dataclass(frozen=True, slots=True)
class EmulatorState:
    """hart、设备与运行期状态的捕获与恢复."""

    harts: DictValues
    devices: DictValues
    runtime: dict

    @classmethod
    def capture(cls, emu: Emulator) -> EmulatorState:
        harts = tuple(hart.snapshot_state() for hart in emu.harts)
        devices: list[dict] = []
        for base, device in emu.bus.device_entries():
            with raise_as(
                Exception,
                SnapshotError(f"设备 {type(device).__name__} 状态捕获失败"),
            ):
                state = device.snapshot_state()
            devices.append(
                {
                    "base": int(base),
                    "size": int(device.size),
                    "kind": type(device).__name__,
                    "state": state,
                }
            )
        return cls(harts, tuple(devices), emu.snapshot_runtime_state())

    def to_dict(self) -> dict:
        return {
            "harts": list(self.harts),
            "devices": list(self.devices),
            "runtime": self.runtime,
        }

    @classmethod
    def from_dict(cls, data: Any) -> EmulatorState:
        if not isinstance(data, dict):
            raise SnapshotError("快照缺少状态数据")
        harts = data.get("harts")
        if not isinstance(harts, list):
            raise SnapshotError("快照 hart 状态非法")
        devices = data.get("devices")
        if not isinstance(devices, list):
            raise SnapshotError("快照设备状态非法")
        runtime = data.get("runtime")
        return cls(
            tuple(harts),
            tuple(devices),
            runtime if isinstance(runtime, dict) else {},
        )

    def restore(self, emu: Emulator) -> None:
        """把已保存的状态恢复到 emu."""
        if len(self.harts) != len(emu.harts):
            raise SnapshotError("快照 hart 数量与当前平台不一致")
        current_devices = emu.bus.device_entries()
        if len(self.devices) != len(current_devices):
            raise SnapshotError("快照设备列表与当前平台不一致")
        for saved, (base, device) in zip(self.devices, current_devices):
            if (
                int(saved.get("base", -1)) != int(base)
                or int(saved.get("size", -1)) != int(device.size)
                or saved.get("kind") != type(device).__name__
            ):
                raise SnapshotError("快照设备布局与当前平台不一致")

        for hart, hart_state in zip(emu.harts, self.harts):
            with raise_as(Exception, SnapshotError("hart 状态恢复失败")):
                hart.restore_state(hart_state)
        for saved, (_base, device) in zip(self.devices, current_devices):
            with raise_as(
                Exception,
                SnapshotError(f"设备 {type(device).__name__} 状态恢复失败"),
            ):
                device.restore_state(saved["state"])
        emu.restore_runtime_state(self.runtime)


__all__ = ["EmulatorState"]
