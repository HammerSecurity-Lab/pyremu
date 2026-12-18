# SPDX-LICENSE-IDENTIFIER: MIT
"""H 扩展寄存器语义: hstatus/vs* 视图、WARL 掩码与虚拟模式别名."""

from __future__ import annotations

import pytest

from pyremu.basic_types.exceptions import CsrAccessError
from pyremu.core.hart import HartWithRegs
from pyremu.core.priv_defs import (
    HEDELEG_MASK,
    HIDELEG_MASK,
    HIE_MASK,
    HSTATUS_SPV,
    HSTATUS_SPVP,
    HSTATUS_VGEIN,
    HSTATUS_VSXL,
    HSTATUS_VSXL_64,
    HSTATUS_VTSR,
    HSTATUS_VTVM,
    HSTATUS_WRITABLE_MASK,
    HVIP_MASK,
    MIP_VSSIP,
    MSTATUS_GVA,
    MSTATUS_MPV,
    MSTATUS_SD,
    MSTATUS_SIE,
    MSTATUS_SUM,
    MSTATUS_SXL,
    MSTATUS_SXL_64,
    MSTATUS_UXL,
    MSTATUS_UXL_64,
    RiscvMode,
    VSIP_SSIP,
    VSIP_TO_HVIP_SHIFT,
    VSIP_VALID_MASK,
)
from pyremu.core.registers import csr_addr_from_name, csr_bank
from pyremu.memory.consts import SATP_MODE_SV39


@pytest.fixture
def hart() -> HartWithRegs:
    h = HartWithRegs(id=0)
    h.mode = RiscvMode.H
    return h


def _read(h: HartWithRegs, name: str) -> int:
    addr = csr_addr_from_name(name)
    assert addr is not None
    return h.read_csr(addr)


def _write(h: HartWithRegs, name: str, value: int) -> None:
    addr = csr_addr_from_name(name)
    assert addr is not None
    h.write_csr(addr, value)


class TestHCsrAddresses:
    def test_htimedelta_and_vsscratch_addresses(self) -> None:
        assert csr_addr_from_name("htimedelta") == 0x605
        assert csr_addr_from_name("htimedeltah") == 0x615
        assert "htvec" not in {csr.name for csr in csr_bank.values()}
        assert csr_bank[0x240].xlen == 64


class TestHStatusRegister:
    def test_reset_reads_vsxl_64(self, hart: HartWithRegs) -> None:
        value = _read(hart, "hstatus")
        assert value & HSTATUS_VSXL == HSTATUS_VSXL_64

    def test_warl_masks_writable_bits(self, hart: HartWithRegs) -> None:
        _write(hart, "hstatus", 0xFFFF_FFFF_FFFF_FFFF)
        value = _read(hart, "hstatus")
        assert value == HSTATUS_WRITABLE_MASK | HSTATUS_VSXL_64
        assert value & HSTATUS_VGEIN
        assert value & HSTATUS_SPV and value & HSTATUS_SPVP
        assert not value & (1 << 5)  # VSBE 未实现大端时只读零

    def test_writable_control_bits_roundtrip(self, hart: HartWithRegs) -> None:
        _write(hart, "hstatus", HSTATUS_VTSR | HSTATUS_SPV)
        assert _read(hart, "hstatus") & (HSTATUS_VTSR | HSTATUS_SPV) == (
            HSTATUS_VTSR | HSTATUS_SPV
        )


class TestHypervisorInterruptRegisters:
    def test_hedeleg_hideleg_hie_hvip_masks(self, hart: HartWithRegs) -> None:
        for name, mask in (
            ("hedeleg", HEDELEG_MASK),
            ("hideleg", HIDELEG_MASK),
            ("hie", HIE_MASK),
            ("hvip", HVIP_MASK),
        ):
            _write(hart, name, 0xFFFF_FFFF_FFFF_FFFF)
            assert _read(hart, name) == mask

    def test_hip_is_read_only_view_of_hvip(self, hart: HartWithRegs) -> None:
        _write(hart, "hvip", HVIP_MASK)
        _write(hart, "hip", 0)
        assert _read(hart, "hip") == HVIP_MASK
        assert _read(hart, "hvip") == HVIP_MASK

    def test_vsip_projects_hvip_and_writes_only_ssip(
        self, hart: HartWithRegs
    ) -> None:
        _write(hart, "hvip", HVIP_MASK)
        assert _read(hart, "vsip") == HVIP_MASK >> VSIP_TO_HVIP_SHIFT
        _write(hart, "vsip", VSIP_SSIP)
        assert _read(hart, "vsip") & VSIP_SSIP
        assert _read(hart, "hvip") & MIP_VSSIP
        _write(hart, "vsip", VSIP_VALID_MASK & ~VSIP_SSIP)
        assert not _read(hart, "hvip") & MIP_VSSIP

    def test_mip_reads_virtual_bits_from_hvip(self, hart: HartWithRegs) -> None:
        _write(hart, "hvip", HVIP_MASK)
        assert _read(hart, "mip") & HVIP_MASK == HVIP_MASK

    def test_vsie_masks_and_roundtrips(self, hart: HartWithRegs) -> None:
        _write(hart, "vsie", 0xFFFF_FFFF_FFFF_FFFF)
        assert _read(hart, "vsie") == VSIP_VALID_MASK
        _write(hart, "vsie", 0)
        assert _read(hart, "vsie") == 0


class TestVSStatusAndShadowing:
    def test_vsstatus_view_and_writable_mask(self, hart: HartWithRegs) -> None:
        _write(hart, "vsstatus", 0xFFFF_FFFF_FFFF_FFFF)
        value = _read(hart, "vsstatus")
        assert value & MSTATUS_UXL == MSTATUS_UXL_64
        assert value & MSTATUS_SD
        _write(hart, "vsstatus", 0)
        assert _read(hart, "vsstatus") == MSTATUS_UXL_64

    def test_virtual_supervisor_access_maps_to_vs_csrs(
        self, hart: HartWithRegs
    ) -> None:
        hart.mode = RiscvMode.S
        hart.is_virtual = True
        _write(hart, "sstatus", MSTATUS_SIE | MSTATUS_SUM)
        assert _read(hart, "sstatus") & (MSTATUS_SIE | MSTATUS_SUM)
        assert not hart.csrs["mstatus"].val & (MSTATUS_SIE | MSTATUS_SUM)
        assert hart.csrs["vsstatus"].val & (MSTATUS_SIE | MSTATUS_SUM)

        _write(hart, "stvec", 0x8000_1234)
        assert _read(hart, "stvec") == 0x8000_1234
        assert hart.csrs["vstvec"].val == 0x8000_1234
        assert hart.csrs["stvec"].val == 0

        _write(hart, "sepc", 0x8000_1236)
        assert _read(hart, "sepc") == 0x8000_1236
        assert hart.csrs["vsepc"].val == 0x8000_1236

        _write(hart, "satp", (SATP_MODE_SV39 << 60) | 0x12345)
        assert _read(hart, "satp") == (SATP_MODE_SV39 << 60) | 0x12345
        assert hart.csrs["vsatp"].val == (SATP_MODE_SV39 << 60) | 0x12345
        assert hart.csrs["satp"].val == 0

    def test_virtual_sip_and_sie_shadow_end_to_end(
        self, hart: HartWithRegs
    ) -> None:
        hart.mode = RiscvMode.S
        hart.is_virtual = True
        _write(hart, "sie", VSIP_VALID_MASK)
        assert _read(hart, "sie") == VSIP_VALID_MASK
        assert hart.csrs["mie"].val == 0
        _write(hart, "sip", VSIP_SSIP)
        assert _read(hart, "sip") & VSIP_SSIP
        assert hart.csrs["hvip"].val & MIP_VSSIP
        _write(hart, "sip", 0)
        assert not hart.csrs["hvip"].val & MIP_VSSIP


class TestMstatusHFields:
    def test_mpv_and_gva_roundtrip_with_sxl_64(
        self, hart: HartWithRegs
    ) -> None:
        _write(hart, "mstatus", MSTATUS_MPV | MSTATUS_GVA)
        value = _read(hart, "mstatus")
        assert value & (MSTATUS_MPV | MSTATUS_GVA) == (
            MSTATUS_MPV | MSTATUS_GVA
        )
        assert value & MSTATUS_SXL == MSTATUS_SXL_64
        assert value & MSTATUS_UXL == MSTATUS_UXL_64


class TestHValidation:
    def test_vtvm_traps_virtual_satp_access(self, hart: HartWithRegs) -> None:
        hart.mode = RiscvMode.S
        hart.is_virtual = True
        _write(hart, "hstatus", HSTATUS_VTVM)
        with pytest.raises(CsrAccessError, match="vtvm"):
            hart.validate_csr(0x180, is_write=False)

    def test_hcounteren_gates_virtual_counters(
        self, hart: HartWithRegs
    ) -> None:
        hart.mode = RiscvMode.S
        hart.is_virtual = True
        hart.csrs["mcounteren"].val = 1
        hart.csrs["hcounteren"].val = 0
        with pytest.raises(CsrAccessError, match="counteren"):
            hart.validate_csr(0xC00, is_write=False)
        hart.csrs["hcounteren"].val = 1
        hart.validate_csr(0xC00, is_write=False)
