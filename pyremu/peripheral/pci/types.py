# SPDX-LICENSE-IDENTIFIER: MIT
"""PCIe 设备标识、BAR、MSI-X 与设备定义."""

from __future__ import annotations

from dataclasses import dataclass

from pyremu.basic_types import AddrRange, FieldPairs, IntValues
from pyremu.peripheral.pci.consts import (
    MSIX_PBA_BITS_PER_UNIT,
    MSIX_TABLE_ENTRY_SIZE,
    PCI_BAR_IO,
    PCI_BAR_MEM_TYPE_64,
    PCI_BAR_PREFETCHABLE,
    PCI_BAR_REGISTER_COUNT,
    PCI_BUS_COUNT,
    PCI_CLASS_CODE_COUNT,
    PCI_DEVICE_ID_COUNT,
    PCI_DEVICES_PER_BUS,
    PCI_FUNCTIONS_PER_DEVICE,
    PCI_REVISION_ID_COUNT,
    PCI_VENDOR_ID_COUNT,
    SRIOV_OFFSET_LIMIT,
    SRIOV_STRIDE_LIMIT,
    SRIOV_VF_COUNT_LIMIT,
)
from pyremu.utils.cast import cast_int, cast_str
from pyremu.utils.mask import mask32, mask64


@dataclass(frozen=True, slots=True)
class PciBdf:
    """PCI 总线、设备与功能号."""

    bus: int
    device: int
    function: int

    def __post_init__(self) -> None:
        if not AddrRange(0, PCI_BUS_COUNT).contains(self.bus):
            raise ValueError(
                f"PCI 总线号超出范围 [0, {PCI_BUS_COUNT - 1}]: {self.bus}"
            )
        if not AddrRange(0, PCI_DEVICES_PER_BUS).contains(self.device):
            raise ValueError(
                f"PCI 设备号超出范围 [0, {PCI_DEVICES_PER_BUS - 1}]: "
                f"{self.device}"
            )
        if not AddrRange(0, PCI_FUNCTIONS_PER_DEVICE).contains(self.function):
            raise ValueError(
                f"PCI 功能号超出范围 [0, {PCI_FUNCTIONS_PER_DEVICE - 1}]: "
                f"{self.function}"
            )

    @property
    def requester_id(self) -> int:
        """配置请求与 IOMMU 设备上下文使用的 16 位 BDF 编码."""
        return (self.bus << 8) | (self.device << 3) | self.function

    @property
    def bus_device(self) -> int:
        return (self.bus << 5) | self.device

    def __str__(self) -> str:
        return f"{self.bus:02x}:{self.device:02x}.{self.function}"


PciBdfs = tuple[PciBdf, ...]


@dataclass(frozen=True, slots=True)
class PciBarSpec:
    """一个 PCIe BAR 的尺寸与属性."""

    index: int
    size: int
    is_64bit: bool = False
    is_prefetchable: bool = False
    is_io: bool = False

    def __post_init__(self) -> None:
        if not AddrRange(0, PCI_BAR_REGISTER_COUNT).contains(self.index):
            raise ValueError(
                f"PCI BAR 索引超出范围 [0, {PCI_BAR_REGISTER_COUNT - 1}]: "
                f"{self.index}"
            )
        if self.size <= 0 or self.size & (self.size - 1):
            raise ValueError(f"PCI BAR 尺寸必须是 2 的幂: {self.size}")
        if self.size < (4 if self.is_io else 16):
            raise ValueError(f"PCI BAR 尺寸过小: {self.size}")
        if self.is_io and self.is_64bit:
            raise ValueError("I/O BAR 不支持 64 位地址")
        if self.is_io and self.is_prefetchable:
            raise ValueError("I/O BAR 不支持可预取属性")
        if self.is_64bit and self.index == PCI_BAR_REGISTER_COUNT - 1:
            raise ValueError("64 位 BAR 不能位于最后一个寄存器")

    @property
    def alignment(self) -> int:
        return self.size

    @property
    def register_count(self) -> int:
        return 2 if self.is_64bit else 1

    def writable_mask(self) -> int:
        """BAR 中可写的地址位掩码; 类型位与对齐以下的位置恒为零."""
        mask = mask64(~(self.size - 1))
        mask &= ~0x3 if self.is_io else ~0xF
        if self.is_64bit:
            return mask
        return mask32(mask)

    def writable_masks(self) -> IntValues:
        """按 BAR 寄存器索引给出每个 32 位寄存器的可写位掩码."""
        if not self.is_64bit:
            return (mask32(self.writable_mask()),)
        full = self.writable_mask()
        return (mask32(full), mask32(full >> 32))

    def type_bits(self) -> int:
        """BAR 低位只读的类型编码."""
        if self.is_io:
            return PCI_BAR_IO
        bits = PCI_BAR_PREFETCHABLE if self.is_prefetchable else 0
        if self.is_64bit:
            bits |= PCI_BAR_MEM_TYPE_64
        return bits

    def to_json(self) -> dict:
        return {
            "index": self.index,
            "size": self.size,
            "is_64bit": self.is_64bit,
            "is_prefetchable": self.is_prefetchable,
            "is_io": self.is_io,
        }

    @classmethod
    def from_json(cls, raw: object) -> PciBarSpec:
        if not isinstance(raw, dict):
            raise ValueError("PCI BAR 须为映射")
        return cls(
            index=cast_int(raw.get("index", 0)),
            size=cast_int(raw.get("size", 0)),
            is_64bit=bool(raw.get("is_64bit", False)),
            is_prefetchable=bool(raw.get("is_prefetchable", False)),
            is_io=bool(raw.get("is_io", False)),
        )


PciBarSpecs = tuple[PciBarSpec, ...]


@dataclass(frozen=True, slots=True)
class PciMsiXSpec:
    """MSI-X 表与挂起位数组在 BAR 内的布局."""

    bar_index: int
    table_offset: int
    pba_offset: int
    vector_count: int

    def __post_init__(self) -> None:
        if not AddrRange(0, PCI_BAR_REGISTER_COUNT).contains(self.bar_index):
            raise ValueError(
                f"MSI-X BAR 索引超出范围 "
                f"[0, {PCI_BAR_REGISTER_COUNT - 1}]: {self.bar_index}"
            )
        if not AddrRange(1, 2048).contains(self.vector_count):
            raise ValueError(
                f"MSI-X 向量数量超出范围 [1, 2048]: {self.vector_count}"
            )
        if self.table_offset % 8 or self.pba_offset % 8:
            raise ValueError("MSI-X 表与挂起位数组偏移须按 8 字节对齐")
        if self.table_offset + self.table_size_bytes > (
            1 << 64
        ) or self.pba_offset + self.pba_size_bytes > (1 << 64):
            raise ValueError("MSI-X 布局溢出")

    @property
    def table_size_bytes(self) -> int:
        return self.vector_count * MSIX_TABLE_ENTRY_SIZE

    @property
    def pba_size_bytes(self) -> int:
        units = (
            self.vector_count + MSIX_PBA_BITS_PER_UNIT - 1
        ) // MSIX_PBA_BITS_PER_UNIT
        return units * 8

    def to_json(self) -> dict:
        return {
            "bar_index": self.bar_index,
            "table_offset": self.table_offset,
            "pba_offset": self.pba_offset,
            "vector_count": self.vector_count,
        }

    @classmethod
    def from_json(cls, raw: object) -> PciMsiXSpec:
        if not isinstance(raw, dict):
            raise ValueError("MSI-X 配置须为映射")
        return cls(
            bar_index=cast_int(raw.get("bar_index", 0)),
            table_offset=cast_int(raw.get("table_offset", 0)),
            pba_offset=cast_int(raw.get("pba_offset", 0)),
            vector_count=cast_int(raw.get("vector_count", 0)),
        )


@dataclass(frozen=True, slots=True)
class PciBridgeWindow:
    """PCI-to-PCI 桥的上游/下游总线号与地址窗口定义."""

    primary_bus: int
    secondary_bus: int
    subordinate_bus: int
    io_window: AddrRange | None = None
    memory_window: AddrRange | None = None
    prefetchable_window: AddrRange | None = None

    def __post_init__(self) -> None:
        for label, value in (
            ("上游总线号", self.primary_bus),
            ("下游起始总线号", self.secondary_bus),
            ("下游结束总线号", self.subordinate_bus),
        ):
            if not AddrRange(0, PCI_BUS_COUNT).contains(value):
                raise ValueError(
                    f"桥的{label}超出范围 [0, {PCI_BUS_COUNT - 1}]: {value}"
                )
        if not self.primary_bus < self.secondary_bus <= self.subordinate_bus:
            raise ValueError(
                "桥的总线号须满足 primary < secondary <= subordinate: "
                f"{self.primary_bus}, {self.secondary_bus}, "
                f"{self.subordinate_bus}"
            )
        for window in (
            self.io_window,
            self.memory_window,
            self.prefetchable_window,
        ):
            if window is not None and window.size <= 0:
                raise ValueError("桥地址窗口的字节数须为正数")

    def contains_bus(self, bus: int) -> bool:
        """子总线号是否落在下游总线范围内."""
        return self.secondary_bus <= bus <= self.subordinate_bus

    def require_child_bus(self, bus: int) -> None:
        """校验子总线号位于下游总线范围内."""
        if not self.contains_bus(bus):
            raise ValueError(
                f"子总线号 {bus} 不在桥 [{self.secondary_bus}, "
                f"{self.subordinate_bus}] 范围内"
            )

    def to_json(self) -> dict:
        return {
            "primary_bus": self.primary_bus,
            "secondary_bus": self.secondary_bus,
            "subordinate_bus": self.subordinate_bus,
            "io_window": (
                None
                if self.io_window is None
                else [self.io_window.base_addr, self.io_window.size]
            ),
            "memory_window": (
                None
                if self.memory_window is None
                else [
                    self.memory_window.base_addr,
                    self.memory_window.size,
                ]
            ),
            "prefetchable_window": (
                None
                if self.prefetchable_window is None
                else [
                    self.prefetchable_window.base_addr,
                    self.prefetchable_window.size,
                ]
            ),
        }

    @staticmethod
    def _parse_window(value: object) -> AddrRange | None:
        if value is None:
            return None
        if not isinstance(value, (list, tuple)) or len(value) != 2:
            raise ValueError("PCI 桥窗口须为二元组")
        return AddrRange(cast_int(value[0]), cast_int(value[1]))

    @classmethod
    def from_json(cls, raw: object) -> PciBridgeWindow:
        if not isinstance(raw, dict):
            raise ValueError("PCI 桥窗口须为映射")
        return cls(
            primary_bus=cast_int(raw.get("primary_bus", 0)),
            secondary_bus=cast_int(raw.get("secondary_bus", 1)),
            subordinate_bus=cast_int(raw.get("subordinate_bus", 1)),
            io_window=cls._parse_window(raw.get("io_window")),
            memory_window=cls._parse_window(raw.get("memory_window")),
            prefetchable_window=cls._parse_window(
                raw.get("prefetchable_window")
            ),
        )


@dataclass(frozen=True, slots=True)
class PciSRIOVSpec:
    """物理功能的 SR-IOV 扩展能力定义."""

    total_vfs: int
    vf_device_id: int
    vf_bars: PciBarSpecs
    first_vf_offset: int = 1
    vf_stride: int = 1

    def __post_init__(self) -> None:
        if not AddrRange(1, SRIOV_VF_COUNT_LIMIT - 1).contains(self.total_vfs):
            raise ValueError(f"SR-IOV 总 VF 数超出范围: {self.total_vfs}")
        if not AddrRange(0, PCI_VENDOR_ID_COUNT).contains(self.vf_device_id):
            raise ValueError(f"SR-IOV VF 设备号超出范围: {self.vf_device_id}")
        if not AddrRange(0, SRIOV_OFFSET_LIMIT).contains(self.first_vf_offset):
            raise ValueError(
                f"SR-IOV 首个 VF 偏移超出范围: {self.first_vf_offset}"
            )
        if not AddrRange(1, SRIOV_STRIDE_LIMIT - 1).contains(self.vf_stride):
            raise ValueError(f"SR-IOV VF 步长超出范围: {self.vf_stride}")
        indices = [bar.index for bar in self.vf_bars]
        if len(indices) != len(set(indices)):
            raise ValueError("PCI BAR 索引重复")
        for bar in self.vf_bars:
            if bar.is_64bit and bar.index + 1 in indices:
                raise ValueError("64 位 BAR 的高位寄存器与其它 BAR 冲突")

    def to_json(self) -> dict:
        return {
            "total_vfs": self.total_vfs,
            "vf_device_id": self.vf_device_id,
            "first_vf_offset": self.first_vf_offset,
            "vf_stride": self.vf_stride,
            "vf_bars": [bar.to_json() for bar in self.vf_bars],
        }

    @classmethod
    def from_json(cls, raw: object) -> PciSRIOVSpec:
        if not isinstance(raw, dict):
            raise ValueError("SR-IOV 配置须为映射")
        bars_raw = raw.get("vf_bars", ())
        if not isinstance(bars_raw, (list, tuple)):
            raise ValueError("SR-IOV 的 vf_bars 须为序列")
        return cls(
            total_vfs=cast_int(raw.get("total_vfs", 0)),
            vf_device_id=cast_int(raw.get("vf_device_id", 0)),
            first_vf_offset=cast_int(raw.get("first_vf_offset", 1)),
            vf_stride=cast_int(raw.get("vf_stride", 1)),
            vf_bars=tuple(PciBarSpec.from_json(item) for item in bars_raw),
        )


@dataclass(frozen=True, slots=True)
class PciDeviceSpec:
    """一种 PCIe 功能的静态定义."""

    name: str
    kind: str
    vendor_id: int
    device_id: int
    class_code: int
    revision_id: int = 0
    bars: PciBarSpecs = ()
    msix: PciMsiXSpec | None = None
    options: FieldPairs = ()
    sriov: PciSRIOVSpec | None = None
    bridge_window: PciBridgeWindow | None = None

    def __post_init__(self) -> None:
        if not self.name or not self.kind:
            raise ValueError("PCIe 设备须给出 name 与 kind")
        if not AddrRange(0, PCI_VENDOR_ID_COUNT).contains(self.vendor_id):
            raise ValueError(
                f"PCI 厂商号超出范围 [0, {PCI_VENDOR_ID_COUNT:x}): "
                f"{self.vendor_id}"
            )
        if not AddrRange(0, PCI_DEVICE_ID_COUNT).contains(self.device_id):
            raise ValueError(
                f"PCI 设备号超出范围 [0, {PCI_DEVICE_ID_COUNT:x}): "
                f"{self.device_id}"
            )
        if not AddrRange(0, PCI_CLASS_CODE_COUNT).contains(self.class_code):
            raise ValueError(
                f"PCI 类代码超出范围 [0, {PCI_CLASS_CODE_COUNT:x}): "
                f"{self.class_code}"
            )
        if not AddrRange(0, PCI_REVISION_ID_COUNT).contains(self.revision_id):
            raise ValueError(
                f"PCI 修订号超出范围 [0, {PCI_REVISION_ID_COUNT}): "
                f"{self.revision_id}"
            )
        indices = [bar.index for bar in self.bars]
        if len(indices) != len(set(indices)):
            raise ValueError("PCI BAR 索引重复")
        for bar in self.bars:
            if bar.is_64bit and bar.index + 1 in indices:
                raise ValueError("64 位 BAR 的高位寄存器与其它 BAR 冲突")
        if self.msix is not None:
            if self.msix.bar_index not in indices:
                raise ValueError("MSI-X 引用的 BAR 不存在")
            self._validate_msix_layout(self.bars)
        if self.sriov is not None:
            self._validate_sriov()

    def _validate_sriov(self) -> None:
        sriov = self.sriov
        assert sriov is not None
        if self.msix is not None:
            indices = [bar.index for bar in sriov.vf_bars]
            if self.msix.bar_index not in indices:
                raise ValueError("MSI-X 引用的 VF BAR 不存在")
            self._validate_msix_layout(sriov.vf_bars)

    def _validate_msix_layout(self, bars: PciBarSpecs) -> None:
        msix = self.msix
        assert msix is not None
        bar_size = next(bar.size for bar in bars if bar.index == msix.bar_index)
        if (
            max(
                msix.table_offset + msix.table_size_bytes,
                msix.pba_offset + msix.pba_size_bytes,
            )
            > bar_size
        ):
            raise ValueError("MSI-X 布局超出所引用 BAR 的范围")

    def option(
        self,
        key: str,
        default: object | None = None,
    ) -> object | None:
        for name, value in self.options:
            if name == key:
                return value
        return default

    def to_json(self) -> dict:
        return {
            "name": self.name,
            "kind": self.kind,
            "vendor_id": self.vendor_id,
            "device_id": self.device_id,
            "class_code": self.class_code,
            "revision_id": self.revision_id,
            "bars": [bar.to_json() for bar in self.bars],
            "msix": self.msix.to_json() if self.msix is not None else None,
            "options": [
                [key, list(value) if isinstance(value, bytes) else value]
                for key, value in self.options
            ],
            "sriov": (self.sriov.to_json() if self.sriov is not None else None),
            "bridge_window": (
                self.bridge_window.to_json()
                if self.bridge_window is not None
                else None
            ),
        }

    @classmethod
    def from_json(cls, raw: object) -> PciDeviceSpec:
        if not isinstance(raw, dict):
            raise ValueError("PCIe 设备定义须为映射")
        bars_raw = raw.get("bars", ())
        if not isinstance(bars_raw, (list, tuple)):
            raise ValueError("PCIe 设备 bars 须为序列")
        msix_raw = raw.get("msix")
        sriov_raw = raw.get("sriov")
        bridge_raw = raw.get("bridge_window")
        options_raw = raw.get("options", ())
        if not isinstance(options_raw, (list, tuple)):
            raise ValueError("PCIe 设备 options 须为序列")
        return cls(
            name=cast_str(raw.get("name", "")),
            kind=cast_str(raw.get("kind", "")),
            vendor_id=cast_int(raw.get("vendor_id", 0)),
            device_id=cast_int(raw.get("device_id", 0)),
            class_code=cast_int(raw.get("class_code", 0)),
            revision_id=cast_int(raw.get("revision_id", 0)),
            bars=tuple(PciBarSpec.from_json(item) for item in bars_raw),
            msix=(
                PciMsiXSpec.from_json(msix_raw)
                if msix_raw is not None
                else None
            ),
            options=tuple(
                (cast_str(entry[0]), entry[1])
                for entry in options_raw
                if isinstance(entry, (list, tuple)) and len(entry) == 2
            ),
            sriov=(
                PciSRIOVSpec.from_json(sriov_raw)
                if sriov_raw is not None
                else None
            ),
            bridge_window=(
                PciBridgeWindow.from_json(bridge_raw)
                if bridge_raw is not None
                else None
            ),
        )


__all__ = [
    "PciBarSpec",
    "PciBdf",
    "PciBridgeWindow",
    "PciDeviceSpec",
    "PciMsiXSpec",
    "PciSRIOVSpec",
]
