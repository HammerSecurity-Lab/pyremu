# SPDX-LICENSE-IDENTIFIER: MIT
"""PCIe 设备定义、BAR/MSI-X 校验与注册表用例."""

from __future__ import annotations

import ctypes
from types import SimpleNamespace

import pytest

from pyremu.emu.native import NativeOps
from pyremu.lib import defs_gen
from pyremu.memory.bus import Bus
from pyremu.nexus import DeviceRunConfig, PciEcamInfo
from pyremu.nexus.peripheral import FFI_DEV_KIND_PCI_ECAM
from pyremu.nexus.peripheral.build import build_device_ffi
from pyremu.peripheral.assembly import (
    DeviceBuildContext,
    PeripheralFactory,
)
from pyremu.peripheral.pci import (
    PciBarSpec,
    PciBdf,
    PciBridgeConfig,
    PciDeviceRegistry,
    PciDeviceSpec,
    PciFunctionConfig,
    PciHostBridge,
    PciMsiXSpec,
)
from pyremu.platform import MmioSlot, PeripheralConfig
from tests.conftest import make_test_config


def test_bdf_encoding_and_string() -> None:
    bdf = PciBdf(bus=0x1A, device=3, function=1)
    assert bdf.requester_id == (0x1A << 8) | (3 << 3) | 1
    assert bdf.bus_device == (0x1A << 5) | 3
    assert str(bdf) == "1a:03.1"
    with pytest.raises(ValueError):
        PciBdf(0x100, 0, 0)
    with pytest.raises(ValueError):
        PciBdf(0, 32, 0)
    with pytest.raises(ValueError):
        PciBdf(0, 0, 8)


def test_bar_requires_power_of_two_and_valid_attributes() -> None:
    bar = PciBarSpec(index=0, size=0x1000, is_64bit=True)
    assert bar.alignment == 0x1000
    assert bar.register_count == 2
    with pytest.raises(ValueError):
        PciBarSpec(index=0, size=0x3000)
    with pytest.raises(ValueError):
        PciBarSpec(index=6, size=0x1000)
    with pytest.raises(ValueError):
        PciBarSpec(index=0, size=0x1000, is_io=True, is_64bit=True)
    with pytest.raises(ValueError):
        PciBarSpec(
            index=0,
            size=0x1000,
            is_io=True,
            is_prefetchable=True,
        )
    with pytest.raises(ValueError):
        PciBarSpec(index=5, size=0x1000, is_64bit=True)
    with pytest.raises(ValueError):
        PciBarSpec(index=0, size=8)
    with pytest.raises(ValueError):
        PciBarSpec(index=0, size=2, is_io=True)
    with pytest.raises(ValueError):
        PciDeviceSpec(
            name="overlap",
            kind="x",
            vendor_id=1,
            device_id=2,
            class_code=0,
            bars=(
                PciBarSpec(index=0, size=0x1000, is_64bit=True),
                PciBarSpec(index=1, size=0x1000),
            ),
        )


def test_msix_layout_and_bar_bounds() -> None:
    msix = PciMsiXSpec(
        bar_index=0,
        table_offset=0x1000,
        pba_offset=0x2000,
        vector_count=65,
    )
    assert msix.table_size_bytes == 65 * 16
    assert msix.pba_size_bytes == 16
    spec = PciDeviceSpec(
        name="net",
        kind="virtio_net",
        vendor_id=0x1AF4,
        device_id=0x1041,
        class_code=0x020000,
        bars=(PciBarSpec(index=0, size=0x4000),),
        msix=msix,
    )
    assert spec.msix == msix
    with pytest.raises(ValueError):
        PciDeviceSpec(
            name="bad",
            kind="x",
            vendor_id=1,
            device_id=2,
            class_code=0,
            bars=(PciBarSpec(index=0, size=0x1000),),
            msix=msix,
        )


def test_registry_lookup_by_id_and_kind() -> None:
    registry = PciDeviceRegistry()
    spec = PciDeviceSpec(
        name="net0",
        kind="virtio_net",
        vendor_id=0x1AF4,
        device_id=0x1041,
        class_code=0x020000,
    )
    registry.register(spec)
    assert registry.lookup(0x1AF4, 0x1041) is spec
    assert registry.by_kind("virtio_net") == (spec,)
    assert registry.specs() == (spec,)
    with pytest.raises(ValueError):
        registry.register(spec)


def _net_spec(
    name: str = "net",
    vendor_id: int = 0x1AF4,
    device_id: int = 0x1041,
) -> PciDeviceSpec:
    msix = PciMsiXSpec(
        bar_index=0,
        table_offset=0x1000,
        pba_offset=0x2000,
        vector_count=65,
    )
    return PciDeviceSpec(
        name=name,
        kind="virtio_net",
        vendor_id=vendor_id,
        device_id=device_id,
        class_code=0x010802,
        revision_id=0x03,
        bars=(
            PciBarSpec(
                index=0,
                size=0x4000,
                is_prefetchable=True,
            ),
            PciBarSpec(
                index=2,
                size=0x200000,
                is_64bit=True,
                is_prefetchable=True,
            ),
            PciBarSpec(index=4, size=0x100, is_io=True),
        ),
        msix=msix,
    )


def _read_u16(target, offset: int) -> int:
    return int.from_bytes(target.read(offset, 2), "little")


def _read_u32(target, offset: int) -> int:
    return int.from_bytes(target.read(offset, 4), "little")


def _write_u32(target, offset: int, value: int) -> None:
    target.write(offset, value.to_bytes(4, "little"))


def test_bar_probe_all_ones_reports_size_and_type_bits() -> None:
    spec = _net_spec()
    function = PciFunctionConfig(spec)
    assert _read_u32(function, 0x10) == 0x08
    assert _read_u32(function, 0x18) == 0x0C
    assert _read_u32(function, 0x1C) == 0
    assert _read_u32(function, 0x20) == 0x01

    _write_u32(function, 0x10, 0xFFFF_FFFF)
    assert _read_u32(function, 0x10) == 0xFFFF_C008
    _write_u32(function, 0x18, 0xFFFF_FFFF)
    _write_u32(function, 0x1C, 0xFFFF_FFFF)
    assert _read_u32(function, 0x18) == 0xFFE0_000C
    assert _read_u32(function, 0x1C) == 0xFFFF_FFFF
    _write_u32(function, 0x20, 0xFFFF_FFFF)
    assert _read_u32(function, 0x20) == 0xFFFF_FF01


def test_bar_assignment_masks_alignment_bits() -> None:
    spec = _net_spec()
    function = PciFunctionConfig(spec)

    _write_u32(function, 0x10, 0x8000_000F)
    assert _read_u32(function, 0x10) == 0x8000_0008
    assert function.bar_base(0) == 0x8000_0000
    assert function.bar_size(0) == 0x4000

    _write_u32(function, 0x18, 0x401F_FFFF)
    _write_u32(function, 0x1C, 0x0000_0001)
    assert _read_u32(function, 0x18) == 0x4000_000C
    assert _read_u32(function, 0x1C) == 1
    assert function.bar_base(2) == 0x1_4000_0000

    _write_u32(function, 0x20, 0x3003)
    assert _read_u32(function, 0x20) == 0x3001
    assert function.bar_base(4) == 0x3000

    _write_u32(function, 0x10, 0)
    assert _read_u32(function, 0x10) == 0x08
    assert function.bar_base(0) == 0


def test_config_header_and_capability_chain() -> None:
    spec = _net_spec()
    function = PciFunctionConfig(spec)
    header = function.read(0, 0x100)
    assert len(header) == 0x100
    assert int.from_bytes(header[0x00:0x02], "little") == 0x1AF4
    assert int.from_bytes(header[0x02:0x04], "little") == 0x1041
    assert header[0x08] == 0x03
    assert header[0x09] == 0x02
    assert header[0x0A] == 0x08
    assert header[0x0B] == 0x01
    assert header[0x0E] == 0
    assert int.from_bytes(header[0x06:0x08], "little") & 0x10
    assert header[0x3D] == 1

    msix_offset = header[0x34]
    assert msix_offset == 0x40
    assert header[msix_offset] == 0x11
    pcie_offset = header[msix_offset + 1]
    assert header[msix_offset + 2] == 64
    table = int.from_bytes(header[msix_offset + 4 : msix_offset + 8], "little")
    assert table == (0x1000 | 0)
    pba = int.from_bytes(header[msix_offset + 8 : msix_offset + 12], "little")
    assert pba == (0x2000 | 0)
    assert pcie_offset == 0x4C
    assert header[pcie_offset] == 0x10
    assert header[pcie_offset + 1] == 0
    flags = int.from_bytes(header[pcie_offset + 2 : pcie_offset + 4], "little")
    assert flags & 0xF == 2
    assert function.read(0x100, 4) == b"\x00\x00\x00\x00"

    function.write(0x04, b"\xff\xff")
    assert function.command == 0x07CF
    assert _read_u16(function, 0x04) == 0x07CF
    function.write(msix_offset + 2, b"\xff\xff")
    assert _read_u16(function, msix_offset + 2) == 0xC040
    function.write(msix_offset + 2, b"\x00\x00")
    assert _read_u16(function, msix_offset + 2) == 0x0040


def test_config_without_msix_links_pcie_capability_first() -> None:
    spec = PciDeviceSpec(
        name="plain",
        kind="test",
        vendor_id=0x1234,
        device_id=0x5678,
        class_code=0,
    )
    function = PciFunctionConfig(spec)
    header = function.read(0, 0x100)
    assert header[0x34] == 0x40
    assert header[0x40] == 0x10
    assert header[0x41] == 0


def test_host_bridge_routes_ecam_and_enumerates_functions() -> None:
    base = 0x3000_0000
    stride = 1 << 20
    bridge = PciHostBridge(
        PciBridgeConfig(base, 2 * stride, bus_start=1, bus_end=2)
    )
    first = PciBdf(1, 0, 0)
    second = PciBdf(2, 3, 1)
    func_first = bridge.add_function(first, _net_spec("a"))
    bridge.add_function(second, _net_spec("b", 0x10EE, 0x9030))
    assert bridge.attached_bdfs() == (first, second)
    assert bridge.function_at(first) is func_first
    assert bridge.function_at(PciBdf(1, 1, 0)) is None

    bus = Bus(ram_size=1024 * 1024, ram_base=0x8000_0000)
    bus.add_device(base, bridge)
    assert int.from_bytes(bus.read(base, 2), "little") == 0x1AF4
    second_offset = base + stride + (3 << 15) + (1 << 12)
    assert int.from_bytes(bus.read(second_offset + 2, 2), "little") == 0x9030
    absent = base + stride
    assert bus.read(absent, 4) == b"\xff\xff\xff\xff"

    _write_u32(bus, base + 0x10, 0x8000_0000)
    assert int.from_bytes(bus.read(base + 0x10, 4), "little") == 0x8000_0008
    assert func_first.bar_base(0) == 0x8000_0000
    bus.write(absent + 0x10, b"\x00\x00\x00\x00")
    assert bus.read(absent + 0x10, 4) == b"\xff\xff\xff\xff"

    found = []
    for bus_number in range(1, 3):
        for device in range(32):
            for function in range(8):
                offset = (
                    base
                    + (bus_number - 1) * stride
                    + (device << 15)
                    + (function << 12)
                )
                if int.from_bytes(bus.read(offset, 2), "little") != 0xFFFF:
                    found.append(PciBdf(bus_number, device, function))
    assert found == [first, second]


def test_host_bridge_rejects_invalid_window_and_duplicate_bdf() -> None:
    stride = 1 << 20
    with pytest.raises(ValueError):
        PciBridgeConfig(0x1000, stride)
    with pytest.raises(ValueError):
        PciBridgeConfig(0x3000_0000, stride - 1, bus_start=0, bus_end=1)
    with pytest.raises(ValueError):
        PciBridgeConfig(0x3000_0000, 2 * stride, bus_start=2, bus_end=1)
    bridge = PciHostBridge(
        PciBridgeConfig(0x3000_0000, stride, bus_start=1, bus_end=1)
    )
    bdf = PciBdf(1, 0, 0)
    bridge.add_function(bdf, _net_spec())
    with pytest.raises(ValueError):
        bridge.add_function(bdf, _net_spec())
    with pytest.raises(ValueError):
        bridge.add_function(
            PciBdf(2, 0, 0),
            _net_spec(),
        )


def test_platform_slot_installs_pci_host_bridge() -> None:
    base = 0x3000_0000
    stride = 1 << 20
    slot = MmioSlot(
        name="pcie",
        kind="pci_host_bridge",
        base=base,
        size=stride,
        align=stride,
        options=(("bus_start", 1), ("bus_end", 1)),
    )
    config = make_test_config(
        uart_base=0,
        spi_base=0,
        i2c_base=0,
        gpio_base=0,
        watchdog_base=0,
        crng_base=0,
        power_base=0,
        virtio_blk_base=0,
        plic_base=0,
    )
    config.periph.slots = (slot,)
    bus = Bus(ram_size=1024 * 1024, ram_base=0x8000_0000)
    devices = PeripheralFactory(
        DeviceBuildContext(
            config=config,
            bus=bus,
            int_ctrl=None,
            irq_sink=None,
            stop_flag=None,
            wake_event=None,
            mem_read=bus.read,
            mem_write=bus.write,
        )
    ).build()
    bridge = devices["pcie"]
    assert isinstance(bridge, PciHostBridge)
    assert (bridge.bus_start, bridge.bus_end) == (1, 1)
    assert bus.read(base, 4) == b"\xff\xff\xff\xff"
    bridge.add_function(PciBdf(1, 0, 0), _net_spec())
    assert int.from_bytes(bus.read(base, 2), "little") == 0x1AF4


def test_default_platform_has_disabled_pcie_slot() -> None:
    slot = PeripheralConfig().slot_named("pcie")
    assert slot.kind == "pci_host_bridge"
    assert slot.base == 0
    assert slot.align == 1 << 20
    assert slot.option("bus_start") == 0
    assert slot.option("bus_end") == 0


def test_pci_ecam_info_shares_function_config_buffers() -> None:
    stride = 1 << 20
    base = 0x3000_0000
    bridge = PciHostBridge(
        PciBridgeConfig(base, stride, bus_start=1, bus_end=1)
    )
    info = PciEcamInfo(bridge)
    assert info.kind == FFI_DEV_KIND_PCI_ECAM
    assert int(info.ctx.base) == base
    assert int(info.ctx.window_size) == stride
    assert (int(info.ctx.bus_start), int(info.ctx.bus_end)) == (1, 1)
    assert int(info.ctx.num_functions) == 0

    bdf = PciBdf(1, 0, 0)
    function = bridge.add_function(bdf, _net_spec())
    parts = build_device_ffi(DeviceRunConfig(native_ops=(info,)))
    part = parts.find(FFI_DEV_KIND_PCI_ECAM)
    assert part is not None
    assert part.base == base
    assert int(info.ctx.num_functions) == 1
    entries = ctypes.cast(
        info.ctx.functions,
        ctypes.POINTER(defs_gen.FfiPciFunctionCtx),
    )
    entry = entries[0]
    assert entry.bdf == bdf.requester_id
    assert entry.config == function.native_config_address
    assert list(entry.bar_writable) == list(function.bar_writable_masks)
    assert entry.msix_control_offset == function.msix_control_offset
    assert ctypes.string_at(entry.config, 4) == (b"\xf4\x1a\x41\x10")

    function.write(0x10, b"\xff\xff\xff\xff")
    assert ctypes.string_at(entry.config + 0x10, 4) == b"\x08\xc0\xff\xff"
    assert function.bar_base(0) == 0xFFFF_C000


class _NativeDeviceProbe(NativeOps):
    """只提供设备登记所需字段的 NativeOps 桩."""

    def __init__(self, devices: dict[str, object]) -> None:
        self.peripherals = devices
        self._native = SimpleNamespace(device_ops=[])


def test_native_device_registration_adds_pci_ecam_ops() -> None:
    bridge = PciHostBridge(
        PciBridgeConfig(0x3000_0000, 1 << 20, bus_start=0, bus_end=0)
    )
    probe = _NativeDeviceProbe({"pcie": bridge})
    probe._init_device_ops()
    assert len(probe._native.device_ops) == 1
    info = probe._native.device_ops[0]
    assert isinstance(info, PciEcamInfo)
    assert info.kind == FFI_DEV_KIND_PCI_ECAM


def test_platform_slot_attaches_virtio_net_pcie_function() -> None:
    stride = 1 << 20
    base = 0x3000_0000
    mac = b"\x02\x00\x00\x00\x00\x11"
    slot = MmioSlot(
        name="pcie",
        kind="pci_host_bridge",
        base=base,
        size=stride,
        align=stride,
        options=(
            ("bus_start", 1),
            ("bus_end", 1),
            ("mac", mac),
        ),
    )
    config = make_test_config(
        uart_base=0,
        spi_base=0,
        i2c_base=0,
        gpio_base=0,
        watchdog_base=0,
        crng_base=0,
        power_base=0,
        virtio_blk_base=0,
        plic_base=0,
    )
    config.periph.slots = (slot,)
    bus = Bus(ram_size=1024 * 1024, ram_base=0x8000_0000)
    devices = PeripheralFactory(
        DeviceBuildContext(
            config=config,
            bus=bus,
            int_ctrl=None,
            irq_sink=None,
            stop_flag=None,
            wake_event=None,
            mem_read=bus.read,
            mem_write=bus.write,
        )
    ).build()
    bridge = devices["pcie"]
    function = bridge.function_at(PciBdf(1, 0, 0))
    assert function is not None
    assert function.native_config_address != 0
    function.assign_bar_base(0, 0x4000_0000)
    assert function.read_bar(0, 0, 4) == b"virt"
