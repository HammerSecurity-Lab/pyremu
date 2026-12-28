# SPDX-LICENSE-IDENTIFIER: MIT
"""PCIe 功能的类型 0 配置空间模型."""

from __future__ import annotations

from collections.abc import Callable
import ctypes
import struct
from typing import Protocol

from pyremu.basic_types import IntPair, IntValues
from pyremu.peripheral.pci.consts import (
    MSIX_CAP_MESSAGE_CONTROL,
    MSIX_CAP_PBA,
    MSIX_CAP_TABLE,
    MSIX_MESSAGE_CTRL_TABLE_SIZE_MASK,
    MSIX_MESSAGE_CTRL_WRITABLE_MASK,
    PCI_BAR0,
    PCI_BAR_REGISTER_COUNT,
    PCI_CACHE_LINE_SIZE,
    PCI_CAP_FIRST_OFFSET,
    PCI_CAP_ID_MSIX,
    PCI_CAP_ID_PCIE,
    PCI_CAPABILITY_POINTER,
    PCI_CLASS,
    PCI_COMMAND,
    PCI_COMMAND_WRITABLE_MASK,
    PCI_CONFIG_HEADER_SIZE,
    PCI_CONFIG_SPACE_SIZE,
    PCI_HEADER_TYPE,
    PCI_INTERRUPT_LINE,
    PCI_INTERRUPT_PIN,
    PCI_INTERRUPT_PIN_INTA,
    PCI_LATENCY_TIMER,
    PCI_MSIX_CAP_LENGTH,
    PCI_PCIE_CAP_LENGTH,
    PCI_PROG_IF,
    PCI_REVISION_ID,
    PCI_STATUS_CAPABILITIES,
    PCI_SUBCLASS,
    PCI_VENDOR_ID,
    PCIE_CAP_DEVICE_TYPE_ENDPOINT,
    PCIE_CAP_FLAGS,
    PCIE_CAP_VERSION,
    PCIE_DEVICE_CTRL,
    PCIE_DEVICE_CTRL_FLR,
    SRIOV_CAP_BAR0,
    SRIOV_CAP_CONTROL,
    SRIOV_CAP_FIRST_VF_OFFSET,
    SRIOV_CAP_INITIAL_VFS,
    SRIOV_CAP_NUM_VFS,
    SRIOV_CAP_OFFSET,
    SRIOV_CAP_SUPPORTED_PAGE_SIZES,
    SRIOV_CAP_TOTAL_VFS,
    SRIOV_CAP_VF_DEVICE_ID,
    SRIOV_CAP_VF_STRIDE,
    SRIOV_CONTROL_VF_ENABLE,
    SRIOV_CONTROL_WRITABLE_MASK,
    SRIOV_EXT_CAP_ID,
    SRIOV_EXT_CAP_VERSION,
    SRIOV_SUPPORTED_PAGE_SIZE_4K,
)
from pyremu.peripheral.pci.msix import PciMsiX
from pyremu.peripheral.pci.types import (
    PciBarSpec,
    PciBarSpecs,
    PciBdf,
    PciDeviceSpec,
)
from pyremu.utils.mask import MASK32
from pyremu.utils.math import align_up

BarRegisterEntry = IntPair
BarRegisterEntries = tuple[BarRegisterEntry, ...]
BarSpecMap = dict[int, PciBarSpec]


class PciFunctionRuntime(Protocol):
    """PCIe 功能 BAR 访问与复位所委托的设备运行时."""

    def bind_function(self, function: PciFunctionConfig) -> None: ...

    def read_bar(
        self,
        bar_index: int,
        offset: int,
        size: int,
    ) -> bytes | None: ...

    def write_bar(self, bar_index: int, offset: int, data: bytes) -> bool: ...

    def reset(self) -> None: ...


class PciSRIOVHandler(Protocol):
    """配置空间写入驱动的 SR-IOV 资源管理接口."""

    def enable_vfs(self, num_vfs: int) -> bool: ...

    def disable_vfs(self) -> None: ...


class PciFunctionConfig:
    """一个 PCIe 功能的配置空间、BAR、MSI-X 与 SR-IOV 状态.

    前 4 KiB 配置空间保存在可共享的字节缓冲区中, Python 与 Rust 加速执行
    引擎读写同一份字节; 头部寄存器按字段掩码写入, 能力与扩展能力按规范实现.
    """

    def _merge_into_field(
        self,
        current: int,
        width: int,
        field_offset: int,
        offset: int,
        data: bytes,
    ) -> int | None:
        """把写入并入字段并返回合并后的值; 未命中字段时返回 None."""
        start = max(offset, field_offset)
        end = min(offset + len(data), field_offset + width)
        if start >= end:
            return None
        field_pos, chunk = (
            start - field_offset,
            data[start - offset : end - offset],
        )

        buf = bytearray(current.to_bytes(width, "little"))
        buf[field_pos : field_pos + len(chunk)] = chunk
        return int.from_bytes(buf, "little")

    def __init__(
        self,
        spec: PciDeviceSpec,
        bdf: PciBdf | None = None,
    ) -> None:
        self.spec = spec
        self.bdf = bdf
        self._config = bytearray(PCI_CONFIG_SPACE_SIZE)
        self._native_view = (
            ctypes.c_uint8 * PCI_CONFIG_SPACE_SIZE
        ).from_buffer(self._config)
        self._bars: dict[int, PciBarSpec] = {
            bar.index: bar for bar in spec.bars
        }
        self._bar_masks = self._build_bar_masks(spec.bars)
        self._bar_registers = self._build_bar_registers(
            self._bars,
            self._bar_masks,
        )
        self._msix = PciMsiX(spec.msix) if spec.msix is not None else None
        self._runtime: PciFunctionRuntime | None = None
        self.irq_source: int | None = None
        self._msi_writer: Callable[[int, int], None] | None = None
        self._sriov_handler: PciSRIOVHandler | None = None
        self._msix_cap_offset = 0
        self._pcie_cap_offset = 0
        self._first_cap_offset = 0
        self._sriov_cap_offset = SRIOV_CAP_OFFSET if spec.sriov else 0
        self._sriov_bar_masks: IntValues = ()
        self._sriov_bar_registers: BarRegisterEntries = ()
        self._build_capabilities()
        self._initialize_config()

    @staticmethod
    def _build_bar_masks(
        bars: PciBarSpecs,
    ) -> IntValues:
        masks = [0] * PCI_BAR_REGISTER_COUNT
        for bar in bars:
            for offset, mask in enumerate(bar.writable_masks()):
                masks[bar.index + offset] = mask
        return tuple(masks)

    @staticmethod
    def _build_bar_registers(
        bars: BarSpecMap,
        masks: IntValues,
        base_offset: int = PCI_BAR0,
    ) -> BarRegisterEntries:
        indices: set[int] = set()
        for bar in bars.values():
            indices.add(bar.index)
            if bar.is_64bit:
                indices.add(bar.index + 1)
        return tuple(
            (base_offset + index * 4, masks[index]) for index in sorted(indices)
        )

    def _build_capabilities(self) -> None:
        offset = PCI_CAP_FIRST_OFFSET
        if self.spec.msix is not None:
            self._msix_cap_offset = offset
            self._first_cap_offset = offset
            offset = align_up(offset + PCI_MSIX_CAP_LENGTH, 4)
        self._pcie_cap_offset = offset
        if self._first_cap_offset == 0:
            self._first_cap_offset = offset
        if offset + PCI_PCIE_CAP_LENGTH > PCI_CONFIG_HEADER_SIZE:
            raise ValueError("PCIe 能力超出配置头范围")

    @property
    def command(self) -> int:
        return int.from_bytes(
            self._config[PCI_COMMAND : PCI_COMMAND + 2], "little"
        )

    @property
    def native_config_address(self) -> int:
        """共享配置空间字节的裸地址."""
        return ctypes.addressof(self._native_view)

    @property
    def bar_writable_masks(self) -> IntValues:
        return self._bar_masks

    @property
    def msix_control_offset(self) -> int:
        if self._msix_cap_offset == 0:
            return 0
        return self._msix_cap_offset + MSIX_CAP_MESSAGE_CONTROL

    @property
    def pcie_device_control_offset(self) -> int:
        return self._pcie_cap_offset + PCIE_DEVICE_CTRL

    @property
    def sriov_cap_offset(self) -> int:
        return self._sriov_cap_offset

    @property
    def msix(self) -> PciMsiX | None:
        return self._msix

    @property
    def is_sriov_enabled(self) -> bool:
        if self._sriov_cap_offset == 0:
            return False
        offset = self._sriov_cap_offset + SRIOV_CAP_CONTROL
        return bool(
            int.from_bytes(self._config[offset : offset + 2], "little")
            & SRIOV_CONTROL_VF_ENABLE
        )

    @property
    def sriov_num_vfs(self) -> int:
        if self._sriov_cap_offset == 0:
            return 0
        offset = self._sriov_cap_offset + SRIOV_CAP_NUM_VFS
        return int.from_bytes(self._config[offset : offset + 2], "little")

    def attach_runtime(self, runtime: PciFunctionRuntime | None) -> None:
        self._runtime = runtime
        if runtime is not None:
            runtime.bind_function(self)

    def set_msi_writer(self, writer: Callable[[int, int], None] | None) -> None:
        self._msi_writer = writer

    def set_sriov_handler(self, handler: PciSRIOVHandler | None) -> None:
        self._sriov_handler = handler

    def bar_base(self, index: int) -> int:
        bar = self._bars.get(index)
        if bar is None:
            raise KeyError(index)
        offset = PCI_BAR0 + bar.index * 4
        low = int.from_bytes(self._config[offset : offset + 4], "little")
        base = low & self._bar_masks[bar.index]
        if bar.is_64bit:
            high = int.from_bytes(
                self._config[offset + 4 : offset + 8], "little"
            )
            base |= (high & self._bar_masks[bar.index + 1]) << 32
        return base

    def bar_size(self, index: int) -> int:
        bar = self._bars.get(index)
        if bar is None:
            raise KeyError(index)
        return bar.size

    def assign_bar_base(self, index: int, base: int) -> None:
        """把 BAR 寄存器地址设置为指定基址, 保留只读类型位."""
        bar = self._bars.get(index)
        if bar is None:
            raise KeyError(index)
        offset = PCI_BAR0 + bar.index * 4
        low_mask = self._bar_masks[bar.index]
        current = int.from_bytes(self._config[offset : offset + 4], "little")
        low_value = (current & ~low_mask & MASK32) | (base & low_mask)
        self._config[offset : offset + 4] = low_value.to_bytes(4, "little")
        if not bar.is_64bit:
            return
        high_mask = self._bar_masks[bar.index + 1]
        high_value = ((base >> 32) & high_mask).to_bytes(4, "little")
        self._config[offset + 4 : offset + 8] = high_value

    def assign_sriov_vf_bar_base(self, index: int, base: int) -> None:
        """设置 PF 的 SR-IOV VF BAR 寄存器中的基址."""
        if self.spec.sriov is None:
            raise KeyError(index)
        bar = next(
            (item for item in self.spec.sriov.vf_bars if item.index == index),
            None,
        )
        if bar is None:
            raise KeyError(index)
        offset = self._sriov_cap_offset + SRIOV_CAP_BAR0 + index * 4
        low_mask = self._sriov_bar_masks[index]
        current = int.from_bytes(self._config[offset : offset + 4], "little")
        low_value = (current & ~low_mask & MASK32) | (base & low_mask)
        self._config[offset : offset + 4] = low_value.to_bytes(4, "little")
        if not bar.is_64bit:
            return
        high_mask = self._sriov_bar_masks[index + 1]
        high_value = ((base >> 32) & high_mask).to_bytes(4, "little")
        self._config[offset + 4 : offset + 8] = high_value

    def read(self, offset: int, size: int) -> bytes:
        """读取配置空间; 越出 4 KiB 配置空间的部分返回零."""
        if size <= 0:
            return b""
        if offset < 0 or offset >= PCI_CONFIG_SPACE_SIZE:
            return b"\x00" * size
        end = min(offset + size, PCI_CONFIG_SPACE_SIZE)
        chunk = bytes(self._config[offset:end])
        return chunk + b"\x00" * (size - len(chunk))

    def write(self, offset: int, data: bytes) -> None:
        """写入配置空间中的可写字段与能力寄存器."""
        if not data or offset < 0 or offset >= PCI_CONFIG_SPACE_SIZE:
            return
        self._write_header(offset, data)
        self._write_pcie_control(offset, data)
        self._write_msix_control(offset, data)
        self._write_sriov(offset, data)
        if self._msix is not None:
            self._msix.sync_pending(self._msix_control(), self._deliver_msi)

    def _write_header(self, offset: int, data: bytes) -> None:
        self._write_field(
            PCI_COMMAND, 2, PCI_COMMAND_WRITABLE_MASK, offset, data
        )
        self._write_field(PCI_CACHE_LINE_SIZE, 1, 0xFF, offset, data)
        self._write_field(PCI_LATENCY_TIMER, 1, 0xFF, offset, data)
        self._write_bar_registers(offset, data)
        self._write_field(PCI_INTERRUPT_LINE, 1, 0xFF, offset, data)

    def _write_field(
        self,
        field_offset: int,
        width: int,
        mask: int,
        offset: int,
        data: bytes,
    ) -> None:
        current = int.from_bytes(
            self._config[field_offset : field_offset + width], "little"
        )
        merged = self._merge_into_field(
            current, width, field_offset, offset, data
        )
        if merged is None:
            return
        full_mask = (1 << (width * 8)) - 1
        updated = (current & ~mask) | (merged & mask)
        self._config[field_offset : field_offset + width] = (
            updated & full_mask
        ).to_bytes(width, "little")

    def _write_bar_registers(self, offset: int, data: bytes) -> None:
        for reg_offset, mask in self._bar_registers:
            self._write_field(reg_offset, 4, mask, offset, data)

    def _write_pcie_control(self, offset: int, data: bytes) -> None:
        field_offset = self.pcie_device_control_offset
        current = int.from_bytes(
            self._config[field_offset : field_offset + 2], "little"
        )
        merged = self._merge_into_field(current, 2, field_offset, offset, data)
        if merged is not None and merged & PCIE_DEVICE_CTRL_FLR:
            self._perform_flr()

    def _write_msix_control(self, offset: int, data: bytes) -> None:
        field_offset = self.msix_control_offset
        if field_offset == 0:
            return
        self._write_field(
            field_offset,
            2,
            MSIX_MESSAGE_CTRL_WRITABLE_MASK,
            offset,
            data,
        )

    def _write_sriov(self, offset: int, data: bytes) -> None:
        if self._sriov_cap_offset == 0 or self.spec.sriov is None:
            return
        self._write_sriov_bars(offset, data)
        self._write_sriov_control(offset, data)

    def _write_sriov_bars(self, offset: int, data: bytes) -> None:
        for reg_offset, mask in self._sriov_bar_registers:
            self._write_field(reg_offset, 4, mask, offset, data)

    def _write_sriov_control(self, offset: int, data: bytes) -> None:
        sriov = self.spec.sriov
        assert sriov is not None
        control_offset = self._sriov_cap_offset + SRIOV_CAP_CONTROL
        num_offset = self._sriov_cap_offset + SRIOV_CAP_NUM_VFS
        old_control = int.from_bytes(
            self._config[control_offset : control_offset + 2], "little"
        )
        old_num = int.from_bytes(
            self._config[num_offset : num_offset + 2], "little"
        )
        merged_control = self._merge_into_field(
            old_control, 2, control_offset, offset, data
        )
        merged_num = self._merge_into_field(
            old_num, 2, num_offset, offset, data
        )
        new_control = (
            old_control if merged_control is None else merged_control
        ) & SRIOV_CONTROL_WRITABLE_MASK
        new_num = old_num if merged_num is None else merged_num
        if not old_control & SRIOV_CONTROL_VF_ENABLE and merged_num is not None:
            new_num = min(new_num & 0xFFFF, sriov.total_vfs)
        is_old_enabled = bool(old_control & SRIOV_CONTROL_VF_ENABLE)
        is_new_enabled = bool(new_control & SRIOV_CONTROL_VF_ENABLE)
        if not is_old_enabled and is_new_enabled:
            if not self._enable_sriov(new_num):
                new_control &= ~SRIOV_CONTROL_VF_ENABLE
        elif is_old_enabled and not is_new_enabled:
            if self._sriov_handler is not None:
                self._sriov_handler.disable_vfs()
            new_num = old_num
        elif is_old_enabled:
            new_num = old_num
        self._config[control_offset : control_offset + 2] = (
            new_control.to_bytes(2, "little")
        )
        self._config[num_offset : num_offset + 2] = new_num.to_bytes(
            2, "little"
        )

    def _enable_sriov(self, num_vfs: int) -> bool:
        if self._sriov_handler is None:
            return False
        return self._sriov_handler.enable_vfs(num_vfs)

    def _perform_flr(self) -> None:
        """执行 VF FLR: 清自复位位, 复位 MSI-X 与设备运行状态."""
        if self._msix is not None:
            self._msix.reset()
        control_offset = self.msix_control_offset
        if control_offset != 0:
            current = int.from_bytes(
                self._config[control_offset : control_offset + 2], "little"
            )
            updated = current & ~MSIX_MESSAGE_CTRL_WRITABLE_MASK
            self._config[control_offset : control_offset + 2] = (
                updated.to_bytes(2, "little")
            )
        if self._runtime is not None:
            self._runtime.reset()

    def _msix_control(self) -> int:
        offset = self.msix_control_offset
        if offset == 0:
            return 0
        return int.from_bytes(self._config[offset : offset + 2], "little")

    def _deliver_msi(self, address: int, data: int) -> bool:
        if self._msi_writer is None:
            return False
        self._msi_writer(address, data)
        return True

    def raise_msix(self, vector: int) -> bool:
        """由设备触发指定 MSI-X 向量."""
        if self._msix is None:
            return False
        return self._msix.raise_vector(
            vector,
            self._msix_control(),
            self._deliver_msi,
        )

    def read_bar(self, bar_index: int, offset: int, size: int) -> bytes:
        """读取指定 BAR 内的字节; MSI-X 表优先于设备运行时."""
        bar = self._bars.get(bar_index)
        if bar is None or size <= 0 or offset < 0:
            return b"\x00" * max(size, 0)
        if offset + size > bar.size:
            return b"\x00" * size
        if self._msix is not None and self._msix.contains_bar(offset, size):
            return self._msix.read(offset, size)
        if self._runtime is not None:
            data = self._runtime.read_bar(bar_index, offset, size)
            if data is not None:
                return data
        return b"\x00" * size

    def write_bar(self, bar_index: int, offset: int, data: bytes) -> bool:
        """写入指定 BAR 内的字节."""
        bar = self._bars.get(bar_index)
        if bar is None or not data or offset < 0:
            return False
        if offset + len(data) > bar.size:
            return False
        if self._msix is not None and self._msix.contains_bar(
            offset, len(data)
        ):
            self._msix.write(
                offset,
                data,
                self._msix_control(),
                self._deliver_msi,
            )
            return True
        if self._runtime is not None:
            self._runtime.write_bar(bar_index, offset, data)
        return True

    def _initialize_config(self) -> None:
        buf = self._config
        struct.pack_into(
            "<HH",
            buf,
            PCI_VENDOR_ID,
            self.spec.vendor_id,
            self.spec.device_id,
        )
        status = PCI_STATUS_CAPABILITIES if self._first_cap_offset else 0
        struct.pack_into("<HH", buf, PCI_COMMAND, 0, status)
        buf[PCI_REVISION_ID] = self.spec.revision_id
        buf[PCI_PROG_IF] = self.spec.class_code & 0xFF
        buf[PCI_SUBCLASS] = (self.spec.class_code >> 8) & 0xFF
        buf[PCI_CLASS] = (self.spec.class_code >> 16) & 0xFF
        buf[PCI_HEADER_TYPE] = 0
        buf[PCI_CAPABILITY_POINTER] = self._first_cap_offset
        buf[PCI_INTERRUPT_PIN] = PCI_INTERRUPT_PIN_INTA
        self._initialize_bars(buf)
        self._initialize_capabilities(buf)
        if self.spec.sriov is not None:
            self._initialize_sriov(buf)

    def _initialize_bars(self, buf: bytearray) -> None:
        for bar in self.spec.bars:
            offset = PCI_BAR0 + bar.index * 4
            struct.pack_into("<I", buf, offset, bar.type_bits())

    def _initialize_capabilities(self, buf: bytearray) -> None:
        if self.spec.msix is not None:
            self._write_msix_capability(buf)
        self._write_pcie_capability(buf)

    def _write_msix_capability(self, buf: bytearray) -> None:
        msix = self.spec.msix
        assert msix is not None
        offset = self._msix_cap_offset
        buf[offset] = PCI_CAP_ID_MSIX
        buf[offset + 1] = self._pcie_cap_offset
        control = (msix.vector_count - 1) & (MSIX_MESSAGE_CTRL_TABLE_SIZE_MASK)
        struct.pack_into("<H", buf, offset + MSIX_CAP_MESSAGE_CONTROL, control)
        table = (msix.table_offset & ~0x7) | msix.bar_index
        struct.pack_into("<I", buf, offset + MSIX_CAP_TABLE, table)
        pba = (msix.pba_offset & ~0x7) | msix.bar_index
        struct.pack_into("<I", buf, offset + MSIX_CAP_PBA, pba)

    def _write_pcie_capability(self, buf: bytearray) -> None:
        offset = self._pcie_cap_offset
        buf[offset] = PCI_CAP_ID_PCIE
        buf[offset + 1] = 0
        flags = PCIE_CAP_VERSION | (PCIE_CAP_DEVICE_TYPE_ENDPOINT << 4)
        struct.pack_into("<H", buf, offset + PCIE_CAP_FLAGS, flags)

    def _initialize_sriov(self, buf: bytearray) -> None:
        sriov = self.spec.sriov
        assert sriov is not None
        offset = self._sriov_cap_offset
        header = SRIOV_EXT_CAP_ID | (SRIOV_EXT_CAP_VERSION << 16)
        struct.pack_into("<I", buf, offset, header)
        struct.pack_into(
            "<H", buf, offset + SRIOV_CAP_INITIAL_VFS, sriov.total_vfs
        )
        struct.pack_into(
            "<H", buf, offset + SRIOV_CAP_TOTAL_VFS, sriov.total_vfs
        )
        struct.pack_into(
            "<H", buf, offset + SRIOV_CAP_FIRST_VF_OFFSET, sriov.first_vf_offset
        )
        struct.pack_into(
            "<H", buf, offset + SRIOV_CAP_VF_STRIDE, sriov.vf_stride
        )
        struct.pack_into(
            "<H", buf, offset + SRIOV_CAP_VF_DEVICE_ID, sriov.vf_device_id
        )
        struct.pack_into(
            "<I",
            buf,
            offset + SRIOV_CAP_SUPPORTED_PAGE_SIZES,
            SRIOV_SUPPORTED_PAGE_SIZE_4K,
        )
        self._sriov_bar_masks = self._build_bar_masks(sriov.vf_bars)
        self._sriov_bar_registers = self._build_bar_registers(
            {bar.index: bar for bar in sriov.vf_bars},
            self._sriov_bar_masks,
            base_offset=SRIOV_CAP_BAR0,
        )
        for bar in sriov.vf_bars:
            bar_offset = offset + SRIOV_CAP_BAR0 + bar.index * 4
            struct.pack_into("<I", buf, bar_offset, bar.type_bits())
        self._sriov_bar_registers = tuple(
            (offset + reg_offset, mask)
            for reg_offset, mask in self._sriov_bar_registers
        )


__all__ = [
    "PciFunctionConfig",
    "PciFunctionRuntime",
    "PciSRIOVHandler",
]
