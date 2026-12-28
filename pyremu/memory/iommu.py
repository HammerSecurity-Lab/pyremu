# SPDX-LICENSE-IDENTIFIER: MIT
"""RISC-V IOMMU 设备上下文表与两级地址翻译."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from pyremu.basic_types import IntValues
from pyremu.memory.mmu import (
    PageWalkAccess,
    sv39_two_stage_translate,
    TwoStageRoots,
    TwoStageTranslation,
)


@dataclass(frozen=True, slots=True)
class IommuDeviceContext:
    """一个设备号的 IOMMU 设备上下文."""

    device_id: int
    roots: TwoStageRoots

    def translate(
        self,
        va: int,
        mem_read_phy: Callable[[int, int], bytes],
        mem_write_phy: Callable[[int, bytes], None] | None = None,
        access: PageWalkAccess = PageWalkAccess(),
    ) -> TwoStageTranslation:
        """按设备上下文的两级根页表翻译一个设备虚拟地址."""
        return sv39_two_stage_translate(
            self.roots,
            va,
            mem_read_phy,
            mem_write_phy,
            access,
        )


class Iommu:
    """按 PCIe 请求号或平台设备号索引的 IOMMU 设备上下文表."""

    def __init__(self) -> None:
        self._contexts: dict[int, IommuDeviceContext] = {}

    def bind_device(
        self,
        device_id: int,
        roots: TwoStageRoots,
    ) -> IommuDeviceContext:
        """绑定一个设备上下文; 同一设备号不可重复绑定."""
        if not 0 <= device_id <= 0xFFFF:
            raise ValueError(f"IOMMU 设备号超出 16 位范围: {device_id}")
        if device_id in self._contexts:
            raise ValueError(f"IOMMU 设备上下文已存在: 0x{device_id:04x}")
        context = IommuDeviceContext(device_id, roots)
        self._contexts[device_id] = context
        return context

    def unbind_device(self, device_id: int) -> bool:
        """解除一个设备上下文; 未绑定时返回 False."""
        return self._contexts.pop(device_id, None) is not None

    def context_for(self, device_id: int) -> IommuDeviceContext | None:
        """按设备号查询设备上下文."""
        return self._contexts.get(device_id)

    def device_ids(self) -> IntValues:
        """按升序返回已绑定的设备号."""
        return tuple(sorted(self._contexts))

    def translate(
        self,
        device_id: int,
        va: int,
        mem_read_phy: Callable[[int, int], bytes],
        mem_write_phy: Callable[[int, bytes], None] | None = None,
        access: PageWalkAccess = PageWalkAccess(),
    ) -> TwoStageTranslation:
        """按设备上下文翻译一个设备虚拟地址."""
        context = self._contexts.get(device_id)
        if context is None:
            raise KeyError(device_id)
        return context.translate(
            va,
            mem_read_phy,
            mem_write_phy,
            access,
        )


__all__ = ["Iommu", "IommuDeviceContext"]
