# SPDX-LICENSE-IDENTIFIER: MIT
"""H 扩展的 IMSIC 客户中断文件与 APLIC 客户目标路由."""

from __future__ import annotations

import pytest

from pyremu.core.hart import HartWithRegs
from pyremu.core.priv_defs import (
    MIP_SGEIP,
    MIP_VSEIP,
    RiscvMode,
    VSIP_SEIP,
    VSIP_VALID_MASK,
)
from pyremu.core.registers import csr_addr_from_name
from pyremu.emulator import Emulator
from pyremu.interrupt.aplic import APLIC
from pyremu.interrupt.consts import (
    APLIC_SETIENUM,
    APLIC_SM_LEVEL_HIGH,
    APLIC_SOURCECFG_BASE,
    APLIC_TARGET_BASE,
    APLIC_TARGET_GUEST_IDX_SHIFT,
    APLIC_TARGET_HART_IDX_SHIFT,
    IMSIC_EIPNUM_CLR_OFF,
    IMSIC_EIPNUM_SET_OFF,
    IMSIC_PAGE_STRIDE,
)
from pyremu.interrupt.imsic import IMSIC


def _csr(name: str) -> int:
    addr = csr_addr_from_name(name)
    assert addr is not None
    return addr


def _read(h: HartWithRegs, name: str) -> int:
    return h.read_csr(_csr(name))


def _write(h: HartWithRegs, name: str, value: int) -> None:
    h.write_csr(_csr(name), value)


def _enable_guest_file(
    imsic: IMSIC,
    hart_id: int,
    guest: int,
    eiid: int,
) -> None:
    imsic.csr_write_guest(hart_id, guest, 0x70, 1)
    imsic.csr_write_guest(hart_id, guest, 0xC0, 1 << eiid)


class TestImsicGuestFiles:
    def test_guest_file_mmio_layout(self) -> None:
        imsic = IMSIC(harts_num=2, geilen=1)
        assert imsic.guest_file_mask() == 0b10
        assert imsic.size == 6 * IMSIC_PAGE_STRIDE
        resolved = imsic._resolve_mmio_ofs(3 * IMSIC_PAGE_STRIDE)
        assert resolved is not None
        hart_id, file, off = resolved
        assert hart_id == 0 and off == 0
        assert file is imsic._guest_file(0, 1)

        resolved = imsic._resolve_mmio_ofs(5 * IMSIC_PAGE_STRIDE)
        assert resolved is not None
        assert resolved[0] == 1
        assert resolved[1] is imsic._guest_file(1, 1)
        assert imsic._resolve_mmio_ofs(6 * IMSIC_PAGE_STRIDE) is None

        padded = IMSIC(harts_num=1, geilen=2)
        assert padded._resolve_mmio_ofs(4 * IMSIC_PAGE_STRIDE) is None

    def test_guest_file_seteipnum_and_clear(self) -> None:
        imsic = IMSIC(harts_num=1, geilen=1)
        _enable_guest_file(imsic, 0, 1, 10)
        base = 2 * IMSIC_PAGE_STRIDE
        imsic.write(base + IMSIC_EIPNUM_SET_OFF, (10).to_bytes(4, "little"))
        assert imsic.guest_file_pending(0, 1)
        assert imsic.guest_pending_mask(0) == 1 << 1
        imsic.write(base + IMSIC_EIPNUM_CLR_OFF, (10).to_bytes(4, "little"))
        assert not imsic.guest_file_pending(0, 1)
        assert imsic.guest_pending_mask(0) == 0

    def test_guest_file_eidelivery_gates_pending(self) -> None:
        imsic = IMSIC(harts_num=1, geilen=1)
        imsic.csr_write_guest(0, 1, 0xC0, 1 << 10)
        imsic.set_guest_ip_number(0, 1, 10)
        assert imsic.guest_pending_mask(0) == 0
        imsic.csr_write_guest(0, 1, 0x70, 1)
        assert imsic.guest_pending_mask(0) == 1 << 1

    def test_guest_index_out_of_range(self) -> None:
        imsic = IMSIC(harts_num=1, geilen=1)
        imsic.set_guest_ip_number(0, 2, 10)
        assert imsic.guest_pending_mask(0) == 0
        assert imsic.csr_read_guest(0, 2, 0x70) == 0

    def test_reset_clears_guest_files(self) -> None:
        imsic = IMSIC(harts_num=1, geilen=1)
        _enable_guest_file(imsic, 0, 1, 10)
        imsic.set_guest_ip_number(0, 1, 10)
        assert imsic.guest_pending_mask(0) != 0
        imsic.reset()
        assert imsic.guest_pending_mask(0) == 0
        assert imsic.csr_read_guest(0, 1, 0x70) == 0


class TestAplicGuestRouting:
    def test_target_guest_idx_injects_guest_file(self) -> None:
        imsic = IMSIC(harts_num=1, geilen=1)
        _enable_guest_file(imsic, 0, 1, 10)
        aplic = APLIC(imsic=imsic, base_addr=0x0C00_0000, irqs_num=64)
        target = (
            (0 << APLIC_TARGET_HART_IDX_SHIFT)
            | (1 << APLIC_TARGET_GUEST_IDX_SHIFT)
            | 10
        )
        aplic.write(APLIC_TARGET_BASE, target.to_bytes(4, "little"))
        aplic.write(
            APLIC_SOURCECFG_BASE, APLIC_SM_LEVEL_HIGH.to_bytes(4, "little")
        )
        aplic.write(APLIC_SETIENUM, (1).to_bytes(4, "little"))
        aplic.set_irq(1, True)
        assert imsic.guest_pending_mask(0) == 1 << 1
        assert imsic.get_pending_mip(0) == 0

    def test_guest_zero_routes_to_s_file(self) -> None:
        imsic = IMSIC(harts_num=1, geilen=1)
        imsic.csr_write(0, "S", 0x70, 1)
        imsic.csr_write(0, "S", 0xC0, 1 << 10)
        aplic = APLIC(imsic=imsic, base_addr=0x0C00_0000, irqs_num=64)
        aplic.write(APLIC_TARGET_BASE, (10).to_bytes(4, "little"))
        aplic.write(
            APLIC_SOURCECFG_BASE, APLIC_SM_LEVEL_HIGH.to_bytes(4, "little")
        )
        aplic.write(APLIC_SETIENUM, (1).to_bytes(4, "little"))
        aplic.set_irq(1, True)
        assert imsic.get_pending_mip(0) & (1 << 9)


class TestHartGuestInterruptCsrs:
    @pytest.fixture
    def hart(self) -> HartWithRegs:
        h = HartWithRegs(id=0)
        h.mode = RiscvMode.H
        h.imsic = IMSIC(harts_num=1, geilen=1)
        return h

    def test_hgeip_hgeie_and_vgein_selection(self, hart: HartWithRegs) -> None:
        imsic = hart.imsic
        assert imsic is not None
        _enable_guest_file(imsic, 0, 1, 10)
        imsic.set_guest_ip_number(0, 1, 10)

        assert _read(hart, "hgeip") == 1 << 1
        _write(hart, "hgeie", 0xFFFF_FFFF)
        assert _read(hart, "hgeie") == 1 << 1
        assert _read(hart, "mip") & MIP_SGEIP

        _write(hart, "hstatus", 1 << 12)
        assert _read(hart, "hvip") == 0
        assert _read(hart, "vsip") & VSIP_SEIP
        assert _read(hart, "mip") & MIP_VSEIP
        assert _read(hart, "hip") & (MIP_VSEIP | MIP_SGEIP)

        _write(hart, "hstatus", 0)
        assert not (_read(hart, "vsip") & VSIP_SEIP)
        assert not (_read(hart, "mip") & MIP_VSEIP)

    def test_vsiselect_vsireg_access_guest_file(
        self, hart: HartWithRegs
    ) -> None:
        imsic = hart.imsic
        assert imsic is not None
        _write(hart, "hstatus", 1 << 12)
        _write(hart, "vsiselect", 0x70)
        _write(hart, "vsireg", 1)
        assert _read(hart, "vsireg") == 1
        assert imsic.csr_read_guest(0, 1, 0x70) == 1

        hart.mode = RiscvMode.S
        hart.is_virtual = True
        _write(hart, "siselect", 0x70)
        assert _read(hart, "siselect") == 0x70
        _write(hart, "sireg", 0)
        assert _read(hart, "sireg") == 0
        assert imsic.csr_read_guest(0, 1, 0x70) == 0

    def test_guest_index_zero_has_no_selected_pending(
        self, hart: HartWithRegs
    ) -> None:
        imsic = hart.imsic
        assert imsic is not None
        _enable_guest_file(imsic, 0, 1, 10)
        imsic.set_guest_ip_number(0, 1, 10)
        _write(hart, "hstatus", 0)
        assert not (_read(hart, "vsip") & VSIP_SEIP)
        assert not (_read(hart, "mip") & MIP_VSEIP)
        assert _read(hart, "hgeip") & (1 << 1)

    def test_vsie_mask_unchanged(self, hart: HartWithRegs) -> None:
        _write(hart, "vsie", 0xFFFF_FFFF_FFFF_FFFF)
        assert _read(hart, "vsie") == VSIP_VALID_MASK
        _write(hart, "vsie", 0)
        assert _read(hart, "vsie") == 0


class TestGuestInterruptPlatform:
    def test_platform_config_reaches_imsic(self, make_aia_config) -> None:
        cfg = make_aia_config()
        cfg.periph.imsic_geilen = 1
        emu = Emulator(cfg)
        try:
            imsic = emu.interrupts.imsic
            assert imsic is not None
            assert imsic.geilen == 1
            assert imsic.guest_index_bits == 1
            assert cfg.device_window_size("imsic_m") == imsic.size
        finally:
            emu.close()
