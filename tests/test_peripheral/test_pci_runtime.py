# SPDX-LICENSE-IDENTIFIER: MIT
"""PCIe 功能的 MSI-X、virtio-net、SR-IOV 与 IOMMU 绑定用例."""

from __future__ import annotations

import pytest

from pyremu.basic_types import AddrRange
from pyremu.check_configs import validate_addr_spaces
from pyremu.interrupt.consts import IMSIC_SEL_EIDELIVERY, IMSIC_SEL_EIE_BASE
from pyremu.interrupt.imsic import IMSIC
from pyremu.memory.bus import Bus
from pyremu.memory.iommu import Iommu
from pyremu.memory.mmu import TwoStageRoots
from pyremu.peripheral.pci import (
    PciBarSpec,
    PciBdf,
    PciBridgeConfig,
    PciBridgeWindow,
    PciDeviceSpec,
    PciHostBridge,
    PciSRIOVSpec,
    SRIOV_CAP_BAR0,
    SRIOV_CAP_CONTROL,
    SRIOV_CAP_INITIAL_VFS,
    SRIOV_CAP_NUM_VFS,
    SRIOV_CAP_OFFSET,
    SRIOV_CAP_TOTAL_VFS,
    SRIOV_CONTROL_VF_ENABLE,
)
from pyremu.peripheral.pci.virtio import (
    PciVirtioNetRuntime,
    VirtioPciOptions,
)

ECAM_BASE = 0x3000_0000
ECAM_STRIDE = 1 << 20
BAR_WINDOW_BASE = 0x5000_0000
BAR_SIZE = 0x4000


def _make_bridge(
    bar_window: AddrRange | None = None,
    irq_sources: tuple[int, ...] | None = None,
) -> PciHostBridge:
    return PciHostBridge(
        PciBridgeConfig(
            ECAM_BASE,
            ECAM_STRIDE,
            bus_start=1,
            bus_end=1,
            bar_window=bar_window,
            irq_sources=irq_sources,
        )
    )


def _attach(
    bridge: PciHostBridge,
    bdf: PciBdf | None = None,
    mac: bytes = b"\x02\x00\x00\x00\x00\x01",
    total_vfs: int = 0,
):
    return PciVirtioNetRuntime.attach(
        bridge,
        bdf or PciBdf(1, 0, 0),
        mac,
        VirtioPciOptions(total_vfs=total_vfs),
    )


def _msix_entry(address: int, data: int, mask: int = 0) -> bytes:
    return (
        address.to_bytes(8, "little")
        + data.to_bytes(4, "little")
        + mask.to_bytes(4, "little")
    )


def test_virtio_net_pci_bar_and_msix_delivery() -> None:
    messages: list[tuple[int, int]] = []
    bridge = _make_bridge()
    bridge.set_msi_writer(
        lambda address, data: messages.append((address, data))
    )
    function, runtime = _attach(bridge)
    function.assign_bar_base(0, 0x4000_0000)
    assert function.read_bar(0, 0, 4) == b"virt"
    assert function.read_bar(0, 8, 4) == (1).to_bytes(4, "little")
    function.write_bar(0, 0x1000, _msix_entry(0x2400_0000, 7))
    function.write(0x42, (0x8000).to_bytes(2, "little"))
    runtime.net.raise_irq()
    assert messages == [(0x2400_0000, 7)]
    assert function.msix is not None
    assert function.msix.pba_bits == 0

    function.write_bar(0, 0x1000 + 12, (1).to_bytes(4, "little"))
    runtime.net.raise_irq()
    assert function.msix.pba_bits == 1
    assert messages == [(0x2400_0000, 7)]
    function.write_bar(0, 0x1000 + 12, (0).to_bytes(4, "little"))
    assert function.msix.pba_bits == 0
    assert messages == [(0x2400_0000, 7), (0x2400_0000, 7)]


def test_virtio_net_pci_flr_resets_device_and_msix() -> None:
    bridge = _make_bridge()
    function, _runtime = _attach(bridge)
    function.assign_bar_base(0, 0x4000_0000)
    function.write_bar(0, 0x070, (0x0F).to_bytes(4, "little"))
    function.write_bar(0, 0x1000, _msix_entry(0x2400_0000, 9, 1))
    function.write(0x42, (0x8000).to_bytes(2, "little"))
    function.write(0x54, (0x8000).to_bytes(2, "little"))
    assert function.read_bar(0, 0x070, 4) == b"\x00\x00\x00\x00"
    assert not int.from_bytes(function.read(0x42, 2), "little") & 0x8000
    assert function.msix is not None
    assert function.msix.entry(0).address == 0
    assert int.from_bytes(function.read(0x54, 2), "little") & 0x8000 == 0


def test_sriov_enable_allocates_bars_irqs_and_iommu_contexts() -> None:
    iommu = Iommu()
    messages: list[tuple[int, int]] = []
    bridge = _make_bridge(
        AddrRange(BAR_WINDOW_BASE, 0x2_0000),
        (10, 11),
    )
    bridge.bind_iommu(iommu, TwoStageRoots(1, 2))
    bridge.set_msi_writer(
        lambda address, data: messages.append((address, data))
    )
    pf_bdf = PciBdf(1, 0, 0)
    function, _runtime = _attach(bridge, pf_bdf, total_vfs=2)
    function.assign_bar_base(0, 0x4000_0000)
    assert (
        int.from_bytes(
            function.read(SRIOV_CAP_OFFSET + SRIOV_CAP_TOTAL_VFS, 2), "little"
        )
        == 2
    )
    assert (
        int.from_bytes(
            function.read(SRIOV_CAP_OFFSET + SRIOV_CAP_INITIAL_VFS, 2), "little"
        )
        == 2
    )
    vf_bar_offset = SRIOV_CAP_OFFSET + SRIOV_CAP_BAR0
    assert bridge.resources.used_bar_count == 0
    assert bridge.resources.used_irq_count == 0
    function.write(vf_bar_offset, b"\xff\xff\xff\xff")
    assert (
        int.from_bytes(function.read(vf_bar_offset, 4), "little") == 0xFFFF_C008
    )

    function.write(
        SRIOV_CAP_OFFSET + SRIOV_CAP_NUM_VFS,
        (2).to_bytes(2, "little"),
    )
    function.write(
        SRIOV_CAP_OFFSET + SRIOV_CAP_CONTROL,
        SRIOV_CONTROL_VF_ENABLE.to_bytes(2, "little"),
    )
    assert function.is_sriov_enabled
    bdfs = bridge.attached_bdfs()
    assert bdfs == (pf_bdf, PciBdf(1, 0, 1), PciBdf(1, 0, 2))
    vf1 = bridge.function_at(PciBdf(1, 0, 1))
    vf2 = bridge.function_at(PciBdf(1, 0, 2))
    assert vf1 is not None and vf2 is not None
    assert vf1.spec.device_id == 0x1042
    assert vf1.bar_base(0) == BAR_WINDOW_BASE
    assert vf2.bar_base(0) == BAR_WINDOW_BASE + BAR_SIZE
    assert {vf1.irq_source, vf2.irq_source} == {10, 11}
    assert (
        int.from_bytes(function.read(vf_bar_offset, 4), "little")
        == BAR_WINDOW_BASE | 8
    )
    assert vf1.msix is not None and vf2.msix is not None
    assert vf1.msix is not vf2.msix
    vf1.write_bar(0, 0x1000, _msix_entry(0x2400_0000, 5))
    vf1.write(0x42, (0x8000).to_bytes(2, "little"))
    vf1.raise_msix(0)
    assert messages == [(0x2400_0000, 5)]
    assert iommu.device_ids() == (
        pf_bdf.requester_id,
        PciBdf(1, 0, 1).requester_id,
        PciBdf(1, 0, 2).requester_id,
    )
    validate_addr_spaces(bridge.bar_addr_spaces())

    function.write(
        SRIOV_CAP_OFFSET + SRIOV_CAP_CONTROL,
        (0).to_bytes(2, "little"),
    )
    assert not function.is_sriov_enabled
    assert bridge.attached_bdfs() == (pf_bdf,)
    assert iommu.device_ids() == (pf_bdf.requester_id,)
    assert bridge.resources.used_bar_count == 0
    assert bridge.resources.used_irq_count == 0


def test_sriov_enable_rejects_atomically_when_resources_run_out() -> None:
    iommu = Iommu()
    bridge = _make_bridge(
        AddrRange(BAR_WINDOW_BASE, BAR_SIZE),
        (10, 11),
    )
    bridge.bind_iommu(iommu, TwoStageRoots(1, 2))
    pf_bdf = PciBdf(1, 0, 0)
    function, _runtime = _attach(bridge, pf_bdf, total_vfs=2)
    function.write(
        SRIOV_CAP_OFFSET + SRIOV_CAP_NUM_VFS,
        (2).to_bytes(2, "little"),
    )
    function.write(
        SRIOV_CAP_OFFSET + SRIOV_CAP_CONTROL,
        SRIOV_CONTROL_VF_ENABLE.to_bytes(2, "little"),
    )
    assert not function.is_sriov_enabled
    assert bridge.attached_bdfs() == (pf_bdf,)
    assert bridge.resources.used_bar_count == 0
    assert bridge.resources.used_irq_count == 0
    assert iommu.device_ids() == (pf_bdf.requester_id,)

    irq_bridge = _make_bridge(
        AddrRange(BAR_WINDOW_BASE, 0x2_0000),
        (10,),
    )
    irq_function, _runtime = _attach(irq_bridge, pf_bdf, total_vfs=2)
    irq_function.write(
        SRIOV_CAP_OFFSET + SRIOV_CAP_NUM_VFS,
        (2).to_bytes(2, "little"),
    )
    irq_function.write(
        SRIOV_CAP_OFFSET + SRIOV_CAP_CONTROL,
        SRIOV_CONTROL_VF_ENABLE.to_bytes(2, "little"),
    )
    assert not irq_function.is_sriov_enabled
    assert irq_bridge.attached_bdfs() == (pf_bdf,)
    assert irq_bridge.resources.used_irq_count == 0


def test_vf_flr_resets_only_target_vf() -> None:
    bridge = _make_bridge(
        AddrRange(BAR_WINDOW_BASE, 0x2_0000),
        (10, 11),
    )
    pf_bdf = PciBdf(1, 0, 0)
    pf, _runtime = _attach(bridge, pf_bdf, total_vfs=2)
    pf.write(SRIOV_CAP_OFFSET + SRIOV_CAP_NUM_VFS, (2).to_bytes(2, "little"))
    pf.write(
        SRIOV_CAP_OFFSET + SRIOV_CAP_CONTROL,
        SRIOV_CONTROL_VF_ENABLE.to_bytes(2, "little"),
    )
    vf1 = bridge.function_at(PciBdf(1, 0, 1))
    vf2 = bridge.function_at(PciBdf(1, 0, 2))
    assert vf1 is not None and vf2 is not None
    for function in (pf, vf1, vf2):
        function.assign_bar_base(0, BAR_WINDOW_BASE + 0x100_000)
    for function in (vf1, vf2):
        function.write_bar(0, 0x070, (0x0F).to_bytes(4, "little"))
        function.write_bar(0, 0x1000, _msix_entry(0x2400_0000, 1))
        function.write(0x42, (0x8000).to_bytes(2, "little"))
    vf1.write(0x54, (0x8000).to_bytes(2, "little"))
    assert vf1.read_bar(0, 0x070, 4) == b"\x00\x00\x00\x00"
    assert vf2.read_bar(0, 0x070, 4) == (0x0F).to_bytes(4, "little")
    assert vf2.msix is not None and vf2.msix.entry(0).address == 0x2400_0000
    assert pf.bar_base(0) == BAR_WINDOW_BASE + 0x100_000


def test_sriov_vf_bar_probe_is_distinct_from_pf_bar() -> None:
    spec = PciDeviceSpec(
        name="custom",
        kind="test",
        vendor_id=1,
        device_id=2,
        class_code=0,
        bars=(PciBarSpec(index=0, size=0x4000, is_prefetchable=True),),
        sriov=PciSRIOVSpec(
            total_vfs=1,
            vf_device_id=3,
            vf_bars=(PciBarSpec(index=0, size=0x8000, is_prefetchable=True),),
        ),
    )
    function = _make_bridge().add_function(PciBdf(1, 0, 0), spec)
    function.write(0x10, b"\xff\xff\xff\xff")
    assert int.from_bytes(function.read(0x10, 4), "little") == 0xFFFF_C008
    vf_bar = SRIOV_CAP_OFFSET + SRIOV_CAP_BAR0
    function.write(vf_bar, b"\xff\xff\xff\xff")
    assert int.from_bytes(function.read(vf_bar, 4), "little") == 0xFFFF_8008


def _pte(ppn: int, is_leaf: bool) -> bytes:
    return (
        (ppn << 10) | 1 | (0b110 | (0b110 << 6) if is_leaf else 0)
    ).to_bytes(8, "little")


def _two_stage_memory() -> tuple[bytearray, object, object]:
    ram = bytearray(0x40000)
    # VS-stage: VA 0x1000 -> GPA 0x4000.
    ram[0x1000:0x1008] = _pte(2, False)
    ram[0x2000:0x2008] = _pte(3, False)
    ram[0x3000 + 8 : 0x3010 + 8] = _pte(4, True)
    # G-stage: VS 页表页 GPA 0x1000/0x2000/0x3000 恒等映射到物理页,
    # 目标 GPA 0x4000 -> PA 0x18000.
    ram[0x10000:0x10008] = _pte(0x11, False)
    ram[0x11000:0x11008] = _pte(0x12, False)
    for index, ppn in ((1, 1), (2, 2), (3, 3), (4, 0x18)):
        start = 0x12000 + index * 8
        ram[start : start + 8] = _pte(ppn, True)
    ram[0x18000:0x18004] = b"DATA"

    def read(addr: int, size: int) -> bytes:
        return bytes(ram[addr : addr + size])

    def write(addr: int, data: bytes) -> None:
        ram[addr : addr + len(data)] = data

    return ram, read, write


def test_iommu_context_binding_and_two_stage_dma_translation() -> None:
    ram, mem_read, mem_write = _two_stage_memory()
    iommu = Iommu()
    roots = TwoStageRoots(vs_root_ppn=1, g_root_ppn=0x10)
    bridge = _make_bridge(
        AddrRange(BAR_WINDOW_BASE, 0x2_0000),
        (10,),
    )
    bridge.bind_iommu(iommu, roots)
    bridge.bind_dma(mem_read, mem_write)
    pf_bdf = PciBdf(1, 0, 0)
    pf, runtime = _attach(bridge, pf_bdf, total_vfs=1)
    vf_bdf = PciBdf(1, 0, 1)
    assert iommu.context_for(pf_bdf.requester_id) is not None
    assert iommu.context_for(pf_bdf.requester_id).roots == roots
    assert runtime.net.mmio.read_phys(0x1000, 4) == b"DATA"
    runtime.net.mmio.write_phys(0x1000, b"WXYZ")
    assert bytes(ram[0x18000:0x18004]) == b"WXYZ"
    assert bridge.dma_read(pf_bdf.requester_id, 0x8000, 4) == b"\x00" * 4

    pf.write(SRIOV_CAP_OFFSET + SRIOV_CAP_NUM_VFS, (1).to_bytes(2, "little"))
    pf.write(
        SRIOV_CAP_OFFSET + SRIOV_CAP_CONTROL,
        SRIOV_CONTROL_VF_ENABLE.to_bytes(2, "little"),
    )
    assert iommu.context_for(vf_bdf.requester_id) is not None
    pf.write(
        SRIOV_CAP_OFFSET + SRIOV_CAP_CONTROL,
        (0).to_bytes(2, "little"),
    )
    assert iommu.context_for(vf_bdf.requester_id) is None
    assert iommu.context_for(pf_bdf.requester_id) is not None


def test_iommu_rejects_duplicate_binding_and_removes_context() -> None:
    iommu = Iommu()
    roots = TwoStageRoots(1, 2)
    iommu.bind_device(0x0100, roots)
    assert iommu.device_ids() == (0x0100,)
    with pytest.raises(ValueError):
        iommu.bind_device(0x0100, roots)
    assert iommu.unbind_device(0x0100)
    assert not iommu.unbind_device(0x0100)
    assert iommu.context_for(0x0100) is None


def test_bridge_window_validates_child_bus_range() -> None:
    window = PciBridgeWindow(
        primary_bus=1,
        secondary_bus=2,
        subordinate_bus=3,
        memory_window=AddrRange(0x6000_0000, 0x100_0000),
    )
    assert window.contains_bus(2)
    assert window.contains_bus(3)
    assert not window.contains_bus(4)
    window.require_child_bus(3)
    with pytest.raises(ValueError, match="不在桥"):
        window.require_child_bus(4)
    with pytest.raises(ValueError, match="primary"):
        PciBridgeWindow(primary_bus=2, secondary_bus=2, subordinate_bus=3)
    roundtrip = PciBridgeWindow.from_json(window.to_json())
    assert roundtrip.to_json() == window.to_json()


def test_msix_delivers_interrupt_through_imsic_doorbell() -> None:
    imsic = IMSIC(
        harts_num=1,
        m_base_addr=0x2400_0000,
        s_base_addr=0x2800_0000,
    )
    bus = Bus(ram_size=0x10_0000, ram_base=0x8000_0000)
    bus.add_device(0x2400_0000, imsic)
    imsic.csr_write(0, "M", IMSIC_SEL_EIDELIVERY, 1)
    imsic.csr_write(0, "M", IMSIC_SEL_EIE_BASE, 1 << 7)
    bridge = _make_bridge()
    bridge.set_msi_writer(
        lambda address, data: bus.write(address, data.to_bytes(4, "little"))
    )
    function, runtime = _attach(bridge)
    function.assign_bar_base(0, 0x4000_0000)
    function.write_bar(0, 0x1000, _msix_entry(0x2400_0000, 7))
    function.write(0x42, (0x8000).to_bytes(2, "little"))
    runtime.net.raise_irq()
    assert imsic.get_pending_mip(0) & (1 << 11)
