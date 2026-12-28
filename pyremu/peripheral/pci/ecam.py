# SPDX-LICENSE-IDENTIFIER: MIT
"""PCIe 主机桥与 ECAM 配置空间窗口."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from pyremu.basic_types import AddrRange, IntPair, IntValues
from pyremu.check_configs import AddrSpaceKind, DevAddrAttrs, DevAddrSpace
from pyremu.memory.bus import Device
from pyremu.memory.consts import PTE_R, PTE_W
from pyremu.memory.iommu import Iommu
from pyremu.memory.mmu import PageWalkAccess, TwoStageRoots
from pyremu.peripheral.pci.config import PciFunctionConfig, PciFunctionRuntime
from pyremu.peripheral.pci.consts import (
    PCI_BUS_COUNT,
    PCI_CONFIG_SPACE_SIZE,
    PCI_ECAM_BUS_STRIDE,
    PCI_ECAM_DEVICE_STRIDE,
    PCI_ECAM_FUNCTION_STRIDE,
)
from pyremu.peripheral.pci.sriov import PciResourceAllocator
from pyremu.peripheral.pci.types import PciBdf, PciBdfs, PciDeviceSpec

PciFunctionAttachment = tuple[PciBdf, PciFunctionConfig]
PciFunctionAttachments = tuple[PciFunctionAttachment, ...]
DecodedBdf = tuple[PciBdf, int]
BarRange = IntPair
DevAddrSpaces = tuple[DevAddrSpace, ...]


@dataclass(frozen=True, slots=True)
class PciBridgeConfig:
    """PCIe 主机桥的几何范围与可用资源窗口."""

    base: int
    size: int
    bus_start: int = 0
    bus_end: int = 0
    bar_window: AddrRange | None = None
    irq_sources: IntValues | None = None

    def __post_init__(self) -> None:
        if not AddrRange(0, PCI_BUS_COUNT).contains(self.bus_start):
            raise ValueError(
                f"PCI 起始总线号超出范围 [0, {PCI_BUS_COUNT - 1}]: "
                f"{self.bus_start}"
            )
        if not AddrRange(
            self.bus_start, PCI_BUS_COUNT - self.bus_start
        ).contains(self.bus_end):
            raise ValueError(
                f"PCI 结束总线号须在 [{self.bus_start}, "
                f"{PCI_BUS_COUNT - 1}] 内: {self.bus_end}"
            )
        bus_count = self.bus_end - self.bus_start + 1
        window_size = bus_count * PCI_ECAM_BUS_STRIDE
        if self.size < window_size:
            raise ValueError(
                f"ECAM 窗口 {self.size} 小于总线范围所需字节数 {window_size}"
            )
        if self.base % PCI_ECAM_BUS_STRIDE:
            raise ValueError(
                f"ECAM 基址须按 {PCI_ECAM_BUS_STRIDE} 字节对齐: {self.base}"
            )
        if self.bar_window is not None and self.bar_window.size <= 0:
            raise ValueError("PCIe BAR 窗口的字节数须为正数")
        if self.irq_sources is not None and len(self.irq_sources) != len(
            set(self.irq_sources)
        ):
            raise ValueError("PCIe 中断源池存在重复编号")


class PciHostBridge(Device):
    """ECAM 配置空间窗口与 PCIe 功能、BAR、IOMMU 上下文管理."""

    def __init__(self, config: PciBridgeConfig) -> None:
        self.config = config
        self.base_addr = config.base
        self.size = config.size
        self._bus_start = config.bus_start
        self._bus_end = config.bus_end
        self._window_size = (
            config.bus_end - config.bus_start + 1
        ) * PCI_ECAM_BUS_STRIDE
        self._functions: dict[PciBdf, PciFunctionConfig] = {}
        self._iommu: Iommu | None = None
        self._iommu_roots: TwoStageRoots | None = None
        self._iommu_bound: set[int] = set()
        self._mem_read: Callable[[int, int], bytes] | None = None
        self._mem_write: Callable[[int, bytes], None] | None = None
        self._msi_writer: Callable[[int, int], None] | None = None
        self.resources = PciResourceAllocator(
            config.bar_window,
            config.irq_sources,
        )

    def bind_dma(
        self,
        mem_read: Callable[[int, int], bytes],
        mem_write: Callable[[int, bytes], None],
    ) -> None:
        """绑定设备 DMA 使用的主存读写入口."""
        self._mem_read = mem_read
        self._mem_write = mem_write

    def bind_iommu(self, iommu: Iommu, roots: TwoStageRoots) -> None:
        """绑定 IOMMU 与各功能的初始两级根页表."""
        self._iommu = iommu
        self._iommu_roots = roots
        for bdf in self._functions:
            self._bind_iommu(bdf)

    def set_msi_writer(self, writer: Callable[[int, int], None]) -> None:
        """设置 MSI 写入回调并应用到已挂接的功能."""
        self._msi_writer = writer
        for function in self._functions.values():
            function.set_msi_writer(writer)

    @property
    def bus_start(self) -> int:
        return self._bus_start

    @property
    def bus_end(self) -> int:
        return self._bus_end

    @property
    def window_size(self) -> int:
        return self._window_size

    def contains_bus(self, bus: int) -> bool:
        """总线号是否落在主机桥范围内."""
        return self._bus_start <= bus <= self._bus_end

    def add_function(
        self,
        bdf: PciBdf,
        spec: PciDeviceSpec,
        runtime: PciFunctionRuntime | None = None,
    ) -> PciFunctionConfig:
        """在指定 BDF 上挂接一个 PCIe 功能."""
        if not self.contains_bus(bdf.bus):
            raise ValueError(f"BDF 总线号超出主机桥范围: {bdf.bus}")
        if bdf in self._functions:
            raise ValueError(f"PCIe 功能已挂接: {bdf}")
        bound = self._bind_iommu(bdf)
        try:
            function = PciFunctionConfig(spec, bdf=bdf)
            function.set_msi_writer(self._msi_writer)
            function.attach_runtime(runtime)
        except Exception:
            if bound:
                self._unbind_iommu(bdf)
            raise
        self._functions[bdf] = function
        return function

    def remove_function(self, bdf: PciBdf) -> PciFunctionConfig | None:
        """移除指定功能并回收其 IOMMU 设备上下文."""
        function = self._functions.pop(bdf, None)
        self._unbind_iommu(bdf)
        return function

    def _bind_iommu(self, bdf: PciBdf) -> bool:
        if self._iommu is None or self._iommu_roots is None:
            return False
        if bdf.requester_id in self._iommu_bound:
            return False
        self._iommu.bind_device(bdf.requester_id, self._iommu_roots)
        self._iommu_bound.add(bdf.requester_id)
        return True

    def _unbind_iommu(self, bdf: PciBdf) -> None:
        if self._iommu is None:
            return
        if bdf.requester_id not in self._iommu_bound:
            return
        self._iommu.unbind_device(bdf.requester_id)
        self._iommu_bound.discard(bdf.requester_id)

    def function_at(self, bdf: PciBdf) -> PciFunctionConfig | None:
        return self._functions.get(bdf)

    def attached_bdfs(self) -> PciBdfs:
        return tuple(sorted(self._functions, key=lambda bdf: bdf.requester_id))

    def attached_functions(
        self,
    ) -> PciFunctionAttachments:
        """按请求号升序返回已挂接的功能."""
        return tuple(
            (bdf, self._functions[bdf]) for bdf in self.attached_bdfs()
        )

    def _decode(self, offset: int) -> DecodedBdf:
        bus = self._bus_start + offset // PCI_ECAM_BUS_STRIDE
        within_bus = offset % PCI_ECAM_BUS_STRIDE
        device = within_bus // PCI_ECAM_DEVICE_STRIDE
        within_device = within_bus % PCI_ECAM_DEVICE_STRIDE
        function = within_device // PCI_ECAM_FUNCTION_STRIDE
        register = within_device % PCI_ECAM_FUNCTION_STRIDE
        return PciBdf(bus, device, function), register

    def read(self, offset: int, size: int) -> bytes:
        """读取 ECAM 配置空间; 未挂接功能返回全 1."""
        if size <= 0:
            return b""
        if offset < 0 or offset >= self._window_size:
            return b"\xff" * size
        bdf, register = self._decode(offset)
        function = self._functions.get(bdf)
        if function is None:
            return b"\xff" * size
        if register >= PCI_CONFIG_SPACE_SIZE:
            return b"\x00" * size
        return function.read(register, size)

    def write(self, offset: int, data: bytes) -> None:
        """写入 ECAM 配置空间; 未挂接功能与扩展范围按规范处理."""
        if not data or offset < 0 or offset >= self._window_size:
            return
        bdf, register = self._decode(offset)
        function = self._functions.get(bdf)
        if function is None or register >= PCI_CONFIG_SPACE_SIZE:
            return
        function.write(register, data)

    def _translate_dma(
        self,
        device_id: int,
        addr: int,
        is_write: bool,
    ) -> BarRange | None:
        """把设备 DMA 地址转换为物理地址与页大小."""
        if self._iommu is None:
            return addr, 0x1000
        context = self._iommu.context_for(device_id)
        if context is None or self._mem_read is None:
            return addr, 0x1000
        access = PageWalkAccess(is_write=is_write)
        result = context.translate(
            addr,
            self._mem_read,
            self._mem_write,
            access,
        )
        if not result.is_success:
            return None
        needed = PTE_W if is_write else PTE_R
        if not result.perm & needed:
            return None
        return result.pa, result.page_size

    def dma_read(self, device_id: int, addr: int, size: int) -> bytes:
        """按设备号读取 DMA 地址区间; 已绑定 IOMMU 时经两级翻译."""
        if self._mem_read is None:
            return b"\x00" * size
        out = bytearray()
        current = addr
        remaining = size
        while remaining > 0:
            translated = self._translate_dma(device_id, current, is_write=False)
            if translated is None:
                return b"\x00" * size
            pa, page_size = translated
            chunk = min(remaining, page_size - current % page_size)
            out.extend(self._mem_read(pa, chunk))
            current += chunk
            remaining -= chunk
        return bytes(out)

    def dma_write(self, device_id: int, addr: int, data: bytes) -> None:
        """按设备号写入 DMA 地址区间; 已绑定 IOMMU 时经两级翻译."""
        if self._mem_write is None:
            return
        offset = 0
        current = addr
        remaining = len(data)
        while remaining > 0:
            translated = self._translate_dma(device_id, current, is_write=True)
            if translated is None:
                return
            pa, page_size = translated
            chunk = min(remaining, page_size - current % page_size)
            self._mem_write(pa, data[offset : offset + chunk])
            current += chunk
            offset += chunk
            remaining -= chunk

    def bar_addr_spaces(self) -> DevAddrSpaces:
        """返回已分配 BAR 与 MSI-X 表/挂起位数组的地址空间."""
        spaces: list[DevAddrSpace] = []
        for bdf, function in self.attached_functions():
            for bar in function.spec.bars:
                base = function.bar_base(bar.index)
                if base == 0:
                    continue
                spaces.append(
                    DevAddrSpace(
                        name=f"{bdf}.bar{bar.index}",
                        kind=AddrSpaceKind.PCIE_BAR,
                        base_addr=base,
                        size=bar.size,
                        align=bar.size,
                        owner=str(bdf),
                        attrs=DevAddrAttrs(
                            is_prefetchable=bar.is_prefetchable,
                            device_id=bdf.requester_id,
                        ),
                    )
                )
                spaces.extend(self._msix_addr_spaces(bdf, function, base))
        return tuple(sorted(spaces, key=lambda item: item.base_addr))

    @staticmethod
    def _msix_addr_spaces(
        bdf: PciBdf,
        function: PciFunctionConfig,
        bar_base: int,
    ) -> DevAddrSpaces:
        msix = function.spec.msix
        if msix is None:
            return ()
        bar = next(
            item for item in function.spec.bars if item.index == msix.bar_index
        )
        if bar_base != function.bar_base(bar.index):
            return ()
        return (
            DevAddrSpace(
                name=f"{bdf}.msix_table",
                kind=AddrSpaceKind.MSIX_TABLE,
                base_addr=bar_base + msix.table_offset,
                size=msix.table_size_bytes,
                align=8,
                owner=str(bdf),
                attrs=DevAddrAttrs(device_id=bdf.requester_id),
            ),
            DevAddrSpace(
                name=f"{bdf}.msix_pba",
                kind=AddrSpaceKind.MSIX_PBA,
                base_addr=bar_base + msix.pba_offset,
                size=msix.pba_size_bytes,
                align=8,
                owner=str(bdf),
                attrs=DevAddrAttrs(device_id=bdf.requester_id),
            ),
        )


__all__ = ["PciBridgeConfig", "PciHostBridge"]
