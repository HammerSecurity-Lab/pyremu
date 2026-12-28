# SPDX-LICENSE-IDENTIFIER: MIT
"""PCIe 设备定义注册表."""

from __future__ import annotations

from pyremu.basic_types import IntPair
from pyremu.peripheral.pci.types import PciDeviceSpec

PciDeviceSpecs = tuple[PciDeviceSpec, ...]


class PciDeviceRegistry:
    """按厂商号与设备号登记 PCIe 设备定义."""

    def __init__(self) -> None:
        self._devices: dict[IntPair, PciDeviceSpec] = {}

    def register(self, spec: PciDeviceSpec) -> None:
        """登记一种设备; 同一 (Vendor ID, Device ID) 不可重复登记."""
        key = (spec.vendor_id, spec.device_id)
        if key in self._devices:
            raise ValueError(
                f"PCIe 设备已登记: vendor=0x{spec.vendor_id:04x}, "
                f"device=0x{spec.device_id:04x}"
            )
        self._devices[key] = spec

    def lookup(
        self,
        vendor_id: int,
        device_id: int,
    ) -> PciDeviceSpec | None:
        return self._devices.get((vendor_id, device_id))

    def by_kind(self, kind: str) -> PciDeviceSpecs:
        return tuple(
            spec for spec in self._devices.values() if spec.kind == kind
        )

    def specs(self) -> PciDeviceSpecs:
        return tuple(self._devices[key] for key in sorted(self._devices))


__all__ = ["PciDeviceRegistry"]
