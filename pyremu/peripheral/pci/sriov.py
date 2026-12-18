# SPDX-LICENSE-IDENTIFIER: MIT
"""PCIe SR-IOV 资源分配与 VF 生命周期管理."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import suppress

from pyremu.basic_types import AddrRange
from pyremu.peripheral.pci.config import PciFunctionRuntime
from pyremu.peripheral.pci.consts import PCI_RID_COUNT
from pyremu.peripheral.pci.types import (
    PciBarSpec,
    PciBdf,
    PciDeviceSpec,
)

BarAllocation = tuple[int, int, int]
VFAllocation = tuple[PciBdf, tuple[BarAllocation, ...], int | None]


class PciResourceAllocator:
    """PCIe BAR 内存窗口与中断源的有限资源分配器."""

    def __init__(
        self,
        bar_window: AddrRange | None = None,
        irq_sources: tuple[int, ...] | None = None,
    ) -> None:
        self._window = bar_window
        self._used_bars: list[tuple[int, int]] = []
        self._irq_sources = (
            None if irq_sources is None else list(sorted(irq_sources))
        )
        self._used_irqs: set[int] = set()

    @property
    def has_bar_window(self) -> bool:
        return self._window is not None

    @property
    def has_irq_pool(self) -> bool:
        return self._irq_sources is not None

    @property
    def used_bar_count(self) -> int:
        return len(self._used_bars)

    @property
    def used_irq_count(self) -> int:
        return len(self._used_irqs)

    def allocate_bars(
        self,
        bars: tuple[PciBarSpec, ...],
    ) -> tuple[BarAllocation, ...] | None:
        """原子地为一组 BAR 分配地址; 空间不足时回滚已分配项."""
        allocations: list[BarAllocation] = []
        for bar in bars:
            base = self._allocate_bar(bar)
            if base is None:
                self.free_bars(tuple(allocations))
                return None
            allocations.append((bar.index, base, bar.size))
        return tuple(allocations)

    def _allocate_bar(self, bar: PciBarSpec) -> int | None:
        if self._window is None:
            return None
        placed = [AddrRange(base, size) for base, size in self._used_bars]
        probe = AddrRange(self._window.base_addr, bar.size)
        base = probe.find_free_base(
            bar.alignment,
            placed,
            self._window.end,
        )
        if base is None:
            return None
        if base < self._window.base_addr or base + bar.size > self._window.end:
            return None
        self._used_bars.append((base, bar.size))
        return base

    def free_bars(self, allocations: tuple[BarAllocation, ...]) -> None:
        for _index, base, size in allocations:
            with suppress(ValueError):
                self._used_bars.remove((base, size))

    def allocate_irq(self) -> int | None:
        """分配一个中断源编号; 池耗尽时返回 None."""
        if self._irq_sources is None:
            return None
        for source in self._irq_sources:
            if source not in self._used_irqs:
                self._used_irqs.add(source)
                return source
        return None

    def free_irq(self, source: int) -> None:
        self._used_irqs.discard(source)


class PciSRIOVController:
    """管理一个 PF 的 VF 分配、启用、禁用与资源回收."""

    def __init__(
        self,
        bridge,
        pf_bdf: PciBdf,
        pf_spec: PciDeviceSpec,
        runtime_factory: Callable[[PciBdf, int], PciFunctionRuntime | None]
        | None = None,
    ) -> None:
        self._bridge = bridge
        self._pf_bdf = pf_bdf
        self._pf_spec = pf_spec
        self._runtime_factory = runtime_factory
        self._vf_bdfs: tuple[PciBdf, ...] = ()
        self._vf_allocs: list[VFAllocation] = []

    @property
    def vf_bdfs(self) -> tuple[PciBdf, ...]:
        return self._vf_bdfs

    @property
    def enabled_count(self) -> int:
        return len(self._vf_bdfs)

    def _vf_bdfs_for(self, num_vfs: int) -> tuple[PciBdf, ...]:
        sriov = self._pf_spec.sriov
        assert sriov is not None
        bdfs: list[PciBdf] = []
        seen: set[PciBdf] = set()
        base = self._pf_bdf.requester_id
        for index in range(num_vfs):
            rid = base + sriov.first_vf_offset + index * sriov.vf_stride
            if rid >= PCI_RID_COUNT:
                raise ValueError("VF 请求号超出 16 位范围")
            bdf = PciBdf(rid >> 8, (rid >> 3) & 0x1F, rid & 0x7)
            if bdf in seen or not self._bridge.contains_bus(bdf.bus):
                raise ValueError(f"VF BDF 不可用: {bdf}")
            if self._bridge.function_at(bdf) is not None:
                raise ValueError(f"VF BDF 已被占用: {bdf}")
            if bdf.device != self._pf_bdf.device:
                raise ValueError("当前实现要求 VF 与 PF 位于同一设备号")
            seen.add(bdf)
            bdfs.append(bdf)
        return tuple(bdfs)

    def _vf_spec(self, bdf: PciBdf) -> PciDeviceSpec:
        sriov = self._pf_spec.sriov
        assert sriov is not None
        return PciDeviceSpec(
            name=f"{self._pf_spec.name}.{bdf.function}",
            kind=self._pf_spec.kind,
            vendor_id=self._pf_spec.vendor_id,
            device_id=sriov.vf_device_id,
            class_code=self._pf_spec.class_code,
            revision_id=self._pf_spec.revision_id,
            bars=sriov.vf_bars,
            msix=self._pf_spec.msix,
            options=self._pf_spec.options,
        )

    def _is_request_valid(self, num_vfs: int) -> bool:
        sriov = self._pf_spec.sriov
        assert sriov is not None
        return 0 <= num_vfs <= sriov.total_vfs and not self._vf_bdfs

    def enable_vfs(self, num_vfs: int) -> bool:
        if not self._is_request_valid(num_vfs):
            return False
        if num_vfs == 0:
            return True
        try:
            bdfs = self._vf_bdfs_for(num_vfs)
        except ValueError:
            return False
        allocations = self._allocate_resources(bdfs)
        if allocations is None:
            return False
        added: list[PciBdf] = []
        for index, (bdf, bars, irq) in enumerate(allocations):
            if not self._add_one_vf(bdf, bars, irq, index):
                self._rollback(added, allocations)
                return False
            added.append(bdf)
        self._vf_bdfs = bdfs
        self._vf_allocs = allocations
        self._publish_vf_bar_bases(allocations[0][1])
        return True

    def _publish_vf_bar_bases(
        self,
        bars: tuple[BarAllocation, ...],
    ) -> None:
        function = self._bridge.function_at(self._pf_bdf)
        if function is None:
            return
        for bar_index, base, _size in bars:
            function.assign_sriov_vf_bar_base(bar_index, base)

    def _add_one_vf(
        self,
        bdf: PciBdf,
        bars: tuple[BarAllocation, ...],
        irq: int | None,
        index: int,
    ) -> bool:
        runtime = (
            self._runtime_factory(bdf, index)
            if self._runtime_factory is not None
            else None
        )
        spec = self._vf_spec(bdf)
        try:
            function = self._bridge.add_function(bdf, spec, runtime=runtime)
        except ValueError:
            return False
        for bar_index, base, _size in bars:
            function.assign_bar_base(bar_index, base)
        function.irq_source = irq
        return True

    def _allocate_resources(
        self,
        bdfs: tuple[PciBdf, ...],
    ) -> list[tuple[PciBdf, tuple[BarAllocation, ...], int | None]] | None:
        sriov = self._pf_spec.sriov
        assert sriov is not None
        allocator = self._bridge.resources
        result: list[VFAllocation] = []
        for bdf in bdfs:
            bars = allocator.allocate_bars(sriov.vf_bars)
            if bars is None:
                self._free_resources(result)
                return None
            irq: int | None = None
            if allocator.has_irq_pool:
                irq = allocator.allocate_irq()
                if irq is None:
                    allocator.free_bars(bars)
                    self._free_resources(result)
                    return None
            result.append((bdf, bars, irq))
        return result

    def _rollback(
        self,
        added: list[PciBdf],
        allocations: list[VFAllocation],
    ) -> None:
        for bdf in reversed(added):
            self._bridge.remove_function(bdf)
        self._free_resources(allocations)

    def _free_resources(
        self,
        allocations: list[VFAllocation],
    ) -> None:
        allocator = self._bridge.resources
        for _bdf, bars, irq in allocations:
            allocator.free_bars(bars)
            if irq is None:
                continue
            allocator.free_irq(irq)

    def disable_vfs(self) -> None:
        if not self._vf_allocs:
            self._vf_bdfs = ()
            return
        for bdf in reversed(self._vf_bdfs):
            self._bridge.remove_function(bdf)
        self._free_resources(self._vf_allocs)
        self._vf_bdfs = ()
        self._vf_allocs = []


__all__ = [
    "BarAllocation",
    "PciResourceAllocator",
    "PciSRIOVController",
]
