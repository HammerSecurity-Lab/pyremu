# SPDX-LICENSE-IDENTIFIER: MIT
"""H 扩展: HS/VS trap 路由、MRET/SRET、WFI、虚拟 CSR 与 HLV/HSV."""

from __future__ import annotations

import pytest

from pyremu.core.hart import HartWithRegs, RatifiedHartAttrs, RiscvMode
from pyremu.core.priv_defs import (
    HSTATUS_GVA,
    HSTATUS_HU,
    HSTATUS_SPV,
    HSTATUS_SPVP,
    HSTATUS_VTSR,
    HSTATUS_VTVM,
    HSTATUS_VTW,
    MIP_VSEIP,
    MIP_VSSIP,
    MSTATUS_GVA,
    MSTATUS_MPV,
    MSTATUS_SIE,
    MSTATUS_SPIE,
    MSTATUS_SPP,
    MSTATUS_SUM,
    MSTATUS_TVM,
    MSTATUS_TW,
    VSIP_SSIP,
)
from pyremu.core.trap_def import TrapInfo, TrapType
from pyremu.emu.hart import Hart
from pyremu.interrupt.clint import CLINT
from pyremu.memory.bus import Bus
from pyremu.memory.consts import (
    PTE_A,
    PTE_D,
    PTE_R,
    PTE_U,
    PTE_V,
    PTE_W,
    PTE_X,
    SATP_MODE_BARE,
    SATP_MODE_SV39,
)

RAM_BASE = 0x8000_0000
RAM_SIZE = 4 * 1024 * 1024
ISA_H = "rv64imafdc_zicsr_zifencei_h"
NSA = 0x8000_0000  # 测试用 guest VA
GPA = 0x8000_0000
PA = 0x8002_0000


def _encode_ppn(ppn: int) -> int:
    return (
        (ppn & 0x3FF) << 10
        | (((ppn >> 10) & 0x1FF) << 20)
        | (((ppn >> 19) & 0x1FFFFFFF) << 29)
    )


def _write_pte(hart: HartWithRegs, pa: int, value: int) -> None:
    assert hart.mem_write_phy is not None
    hart.mem_write_phy(pa, value.to_bytes(8, "little"))


def _pointer(hart: HartWithRegs, pa: int, ppn: int) -> None:
    _write_pte(hart, pa, PTE_V | _encode_ppn(ppn))


def _leaf(hart: HartWithRegs, pa: int, ppn: int, flags: int) -> None:
    _write_pte(
        hart,
        pa,
        PTE_V | PTE_A | PTE_D | flags | _encode_ppn(ppn),
    )


def _make_hart(isa: str = ISA_H) -> Hart:
    h = Hart(
        id=0,
        ratified_hart_attrs=RatifiedHartAttrs.from_platform(64, isa),
    )
    bus = Bus(ram_size=RAM_SIZE, ram_base=RAM_BASE)
    h.mem_read_phy = bus.read
    h.mem_write_phy = bus.write
    h.bus = bus
    h.pc = RAM_BASE
    h.csrs["mtvec"].val = 0x8001_0000
    h.csrs["stvec"].val = 0x8002_0000
    h.csrs["vstvec"].val = 0x8003_0000
    h.csrs["pmpcfg0"].val = 0x1F
    h.csrs["pmpaddr0"].val = 0x003F_FFFF_FFFF_FFFF
    return h


def _enable_two_stage(
    h: HartWithRegs,
    va: int = NSA,
    gpa: int = GPA,
    vs_flags: int = PTE_R | PTE_W | PTE_X,
    g_flags: int = PTE_R | PTE_W | PTE_X,
) -> None:
    """建立 VA -> GPA -> PA 两阶段映射, 并映射 VS 页表页自身."""
    vpn2 = (va >> 30) & 0x1FF
    vpn1 = (va >> 21) & 0x1FF
    vpn0 = (va >> 12) & 0x1FF
    # VS 页表物理页: 0x80001000/2000/3000; GPA 与物理地址恒等映射.
    _pointer(h, 0x8000_1000 + vpn2 * 8, 0x80002)
    _pointer(h, 0x8000_2000 + vpn1 * 8, 0x80003)
    _leaf(h, 0x8000_3000 + vpn0 * 8, gpa >> 12, vs_flags)
    # G-stage 根 0x80004000 -> L1 0x80005000 -> L2 0x80006000.
    _pointer(h, 0x8000_4000 + 2 * 8, 0x80005)
    _pointer(h, 0x8000_5000, 0x80006)
    for idx, ppn in (
        (1, 0x80001),
        (2, 0x80002),
        (3, 0x80003),
    ):
        _leaf(h, 0x8000_6000 + idx * 8, ppn, PTE_R | PTE_W | PTE_X)
    _leaf(h, 0x8000_6000 + vpn0 * 8, PA >> 12, g_flags)
    h.vsatp_val = (SATP_MODE_SV39 << 60) | 0x80001
    h.hgatp_val = (SATP_MODE_SV39 << 60) | (3 << 44) | 0x80004


def _hlv_w(rd: int, rs1: int) -> int:
    return 0x68004073 | (rs1 << 15) | (rd << 7)


def _hlvx_wu(rd: int, rs1: int) -> int:
    return 0x68304073 | (rs1 << 15) | (rd << 7)


def _hsv_w(rs1: int, rs2: int) -> int:
    return 0x6A004073 | (rs1 << 15) | (rs2 << 20)


class TestHypervisorTrapRouting:
    def test_vs_exception_routes_to_vs_when_hdeleg_set(self) -> None:
        h = _make_hart()
        h.mode = RiscvMode.S
        h.is_virtual = True
        h.pc = 0x8000_5000
        h.csrs["medeleg"].val = 1 << 2
        h.csrs["hedeleg"].val = 1 << 2
        h.csrs["vsstatus"].val = MSTATUS_SIE
        h.deliver_trap(TrapType.IllInstr, tval=0xDEAD)
        assert h.mode is RiscvMode.S and h.is_virtual
        assert h.pc == 0x8003_0000
        assert h.csrs["vsepc"].val == 0x8000_5000
        assert h.csrs["vscause"].val == 2
        assert h.csrs["vstval"].val == 0xDEAD
        vsstatus = h.csrs["vsstatus"].val
        assert vsstatus & MSTATUS_SPIE and vsstatus & MSTATUS_SPP
        assert not vsstatus & MSTATUS_SIE
        assert h.csrs["htval"].val == 0
        assert h.csrs["htinst"].val == 0
        assert h.csrs["hstatus"].val & HSTATUS_GVA == 0

    def test_vs_exception_routes_to_hs_when_hdeleg_clear(self) -> None:
        h = _make_hart()
        h.mode = RiscvMode.S
        h.is_virtual = True
        h.pc = 0x8000_5000
        h.csrs["medeleg"].val = 1 << 2
        h.mstatus_val = MSTATUS_SIE
        h.csrs["vsstatus"].val = MSTATUS_SIE
        h.deliver_trap(TrapType.IllInstr, tval=0xDEAD)
        assert h.mode is RiscvMode.S and not h.is_virtual
        assert h.pc == 0x8002_0000
        assert h.sepc_val == 0x8000_5000
        assert h.scause_val == 2
        assert h.stval_val == 0xDEAD
        hs = h.mstatus_val
        assert hs & MSTATUS_SPP and hs & MSTATUS_SPIE
        assert not hs & MSTATUS_SIE
        hstatus = h.csrs["hstatus"].val
        assert hstatus & HSTATUS_SPV and hstatus & HSTATUS_SPVP
        # VS 状态寄存器不被 HS trap 改写.
        assert h.csrs["vsstatus"].val & MSTATUS_SIE

    def test_virtual_user_exception_to_hs_sets_spvp_zero(self) -> None:
        h = _make_hart()
        h.mode = RiscvMode.U
        h.is_virtual = True
        h.csrs["medeleg"].val = 1 << 2
        h.deliver_trap(TrapType.IllInstr, tval=1)
        hstatus = h.csrs["hstatus"].val
        assert hstatus & HSTATUS_SPV
        assert not hstatus & HSTATUS_SPVP
        assert h.mode is RiscvMode.S and not h.is_virtual

    def test_virtual_trap_to_m_sets_mpv_and_metadata(self) -> None:
        h = _make_hart()
        h.mode = RiscvMode.S
        h.is_virtual = True
        h.pc = 0x8000_5000
        h.deliver_trap(
            TrapType.LdGuestPageFault,
            tval=0xABC,
            info=TrapInfo(guest_gpa=0x12340, tinst=0x3000, is_gva=True),
        )
        assert h.mode is RiscvMode.M and not h.is_virtual
        assert h.csrs["mtval2"].val == 0x12340 >> 2
        assert h.csrs["mtinst"].val == 0x3000
        mstatus = h.mstatus_val
        assert mstatus & MSTATUS_MPV and mstatus & MSTATUS_GVA

    def test_mret_mpv_enters_virtual_mode(self) -> None:
        h = _make_hart()
        h.mode = RiscvMode.M
        h.csrs["mepc"].val = 0x8000_5000
        h.csrs["mstatus"].val = (1 << 11) | MSTATUS_MPV
        h.pc = 0x8000_1000
        h.exec_instr(0x30200073)
        assert h.mode is RiscvMode.S and h.is_virtual
        assert h.pc == 0x8000_5000
        assert not h.mstatus_val & MSTATUS_MPV

    def test_sret_spv_enters_virtual_mode(self) -> None:
        h = _make_hart()
        h.mode = RiscvMode.S
        h.is_virtual = False
        h.sepc_val = 0x8000_5000
        h.mstatus_val = MSTATUS_SPIE  # SPP=0
        h.csrs["hstatus"].val = HSTATUS_SPV
        h.pc = 0x8000_1000
        h.exec_instr(0x10200073)
        assert h.mode is RiscvMode.U and h.is_virtual
        assert h.pc == 0x8000_5000
        assert not h.csrs["hstatus"].val & HSTATUS_SPV
        assert h.mstatus_val & MSTATUS_SIE

    def test_sret_in_vs_uses_vs_csr_and_stays_virtual(self) -> None:
        h = _make_hart()
        h.mode = RiscvMode.S
        h.is_virtual = True
        h.csrs["vsepc"].val = 0x8000_6000
        h.csrs["vsstatus"].val = MSTATUS_SPIE | MSTATUS_SPP
        h.pc = 0x8000_1000
        h.exec_instr(0x10200073)
        assert h.mode is RiscvMode.S and h.is_virtual
        assert h.pc == 0x8000_6000
        assert h.csrs["vsstatus"].val & MSTATUS_SIE
        assert not h.csrs["vsstatus"].val & MSTATUS_SPP

    def test_sret_vtsr_raises_virtual_instruction(self) -> None:
        h = _make_hart()
        h.mode = RiscvMode.S
        h.is_virtual = True
        h.csrs["medeleg"].val = 1 << 22
        h.csrs["hstatus"].val = HSTATUS_VTSR
        h.pc = 0x8000_1000
        h.exec_instr(0x10200073)
        assert h.scause_val == 22
        assert h.stval_val == 0x10200073
        assert h.mode is RiscvMode.S and not h.is_virtual

    @pytest.mark.parametrize(
        ("mode", "mstatus", "hstatus", "cause"),
        [
            (RiscvMode.S, MSTATUS_TW, 0, 2),
            (RiscvMode.U, MSTATUS_TW, 0, 22),
            (RiscvMode.S, 0, HSTATUS_VTW, 22),
        ],
    )
    def test_wfi_virtual_and_tw_checks(
        self,
        mode: RiscvMode,
        mstatus: int,
        hstatus: int,
        cause: int,
    ) -> None:
        h = _make_hart()
        h.mode = mode
        h.is_virtual = True
        h.mstatus_val = mstatus
        h.csrs["hstatus"].val = hstatus
        h.csrs["medeleg"].val = 1 << 22 if cause == 22 else 0
        h.csrs["hedeleg"].val = 0
        h.pc = 0x8000_1000
        h.exec_instr(0x10500073)
        assert not h._waiting
        if cause == 22:
            assert h.scause_val == 22
        else:
            assert h.mcause_val == 2


class TestHypervisorInterrupts:
    def test_vs_interrupt_delivered_with_shifted_cause(self) -> None:
        h = _make_hart()
        h.mode = RiscvMode.S
        h.is_virtual = True
        h.csrs["mideleg"].val = MIP_VSSIP
        h.csrs["hideleg"].val = MIP_VSSIP
        h.csrs["hie"].val = MIP_VSSIP
        h.csrs["vsie"].val = VSIP_SSIP
        h.csrs["vsstatus"].val = MSTATUS_SIE
        h.csrs["mip"].val = MIP_VSSIP

        h.interrupt_ctrl = CLINT(harts_num=1)
        assert h.check_pending_interrupts()
        assert h.mode is RiscvMode.S and h.is_virtual
        assert h.csrs["vscause"].val == (1 << 63) | 1
        assert h.pc == 0x8003_0000

    def test_hs_interrupt_preempts_vs_when_not_hideleg(self) -> None:
        h = _make_hart()
        h.mode = RiscvMode.S
        h.is_virtual = True
        h.csrs["mideleg"].val = 1 << 10
        h.csrs["hie"].val = 1 << 10
        h.csrs["mip"].val = 1 << 10

        h.interrupt_ctrl = CLINT(harts_num=1)
        assert h.check_pending_interrupts()
        assert h.mode is RiscvMode.S and not h.is_virtual
        assert h.scause_val == (1 << 63) | 10
        assert h.csrs["hstatus"].val & HSTATUS_SPV

    def test_wfi_wakes_on_vs_pending_bits(self) -> None:
        h = _make_hart()
        h.mode = RiscvMode.S
        h.is_virtual = True
        h.csrs["hie"].val = MIP_VSEIP
        h.csrs["hideleg"].val = MIP_VSEIP
        h.csrs["vsie"].val = 1 << 9
        h.csrs["hvip"].val = 0
        h.csrs["vsstatus"].val = 0
        h.pc = 0x8000_1000
        h.exec_instr(0x10500073)
        assert h._waiting
        h.interrupt_ctrl = CLINT(harts_num=1)
        h.csrs["hvip"].val = MIP_VSEIP
        h.sync_pending_interrupts()
        assert h.wake_hart_from_wfi()

    def test_wfi_nop_when_vs_pending_enabled(self) -> None:
        h = _make_hart()
        h.mode = RiscvMode.S
        h.is_virtual = True
        h.csrs["hie"].val = MIP_VSEIP
        h.csrs["vsie"].val = 1 << 9
        h.csrs["hvip"].val = MIP_VSEIP
        h.pc = 0x8000_1000
        assert h.exec_instr(0x10500073) == 4
        assert not h._waiting


class TestHypervisorCSRVirt:
    def test_vs_access_h_csr_is_virtual_instruction(self) -> None:
        h = _make_hart()
        h.mode = RiscvMode.S
        h.is_virtual = True
        h.csrs["medeleg"].val = 1 << 22
        # csrr t0, hstatus (0x600)
        instr = (0x600 << 20) | (2 << 12) | (5 << 7) | 0x73
        h.exec_instr(instr)
        assert h.scause_val == 22

    def test_vs_satp_vtvm_is_virtual_instruction(self) -> None:
        h = _make_hart()
        h.mode = RiscvMode.S
        h.is_virtual = True
        h.csrs["medeleg"].val = 1 << 22
        h.csrs["hstatus"].val = HSTATUS_VTVM
        instr = (0x180 << 20) | (2 << 12) | (5 << 7) | 0x73
        h.exec_instr(instr)
        assert h.scause_val == 22

    def test_vs_hcounteren_missing_is_virtual_instruction(self) -> None:
        h = _make_hart()
        h.mode = RiscvMode.S
        h.is_virtual = True
        h.csrs["medeleg"].val = 1 << 22
        h.csrs["mcounteren"].val = 1
        h.csrs["hcounteren"].val = 0
        instr = (0xC00 << 20) | (2 << 12) | (5 << 7) | 0x73
        h.exec_instr(instr)
        assert h.scause_val == 22

    def test_sfence_vma_vtvm_traps_virtual_instruction(self) -> None:
        h = _make_hart()
        h.mode = RiscvMode.S
        h.is_virtual = True
        h.csrs["medeleg"].val = 1 << 22
        h.csrs["hstatus"].val = HSTATUS_VTVM
        h.pc = 0x8000_1000
        h.exec_instr(0x12000073)
        assert h.scause_val == 22


class TestHypervisorHlsv:
    def test_hlv_hsv_translate_guest_address(self) -> None:
        h = _make_hart()
        _enable_two_stage(h)
        h.mode = RiscvMode.M
        h.csrs["hstatus"].val = HSTATUS_SPVP
        assert h.mem_write_phy is not None
        h.mem_write_phy(PA, b"WXYZ")
        h.gprs[6] = NSA
        h.gprs[10] = 0
        advance = h.exec_instr(_hlv_w(10, 6))
        assert advance == 4
        assert h.gprs[10] == int.from_bytes(b"WXYZ", "little")
        h.gprs[11] = 0x1122_3344
        assert h.exec_instr(_hsv_w(6, 11)) == 4
        assert h.mem_read_phy(PA, 4) == b'D3"\x11'

    def test_hlvx_checks_execute_permission(self) -> None:
        h = _make_hart()
        _enable_two_stage(h, vs_flags=PTE_R | PTE_W | PTE_U)
        h.mode = RiscvMode.M
        h.csrs["hstatus"].val = HSTATUS_SPVP
        h.mem_write_phy(PA, b"ABCD")
        h.gprs[6] = NSA
        h.exec_instr(_hlvx_wu(10, 6))
        assert h.mcause_val == 12
        assert h.mtval_val == NSA
        assert h.mstatus_val & MSTATUS_GVA

    def test_hlv_in_user_mode_requires_hu_and_sum(self) -> None:
        h = _make_hart()
        _enable_two_stage(
            h,
            vs_flags=PTE_R | PTE_W | PTE_X | PTE_U,
        )
        h.mode = RiscvMode.U
        h.csrs["hstatus"].val = HSTATUS_HU | HSTATUS_SPVP
        h.csrs["vsstatus"].val = MSTATUS_SUM
        h.mem_write_phy(PA, b"USER")
        h.gprs[6] = NSA
        assert h.exec_instr(_hlv_w(10, 6)) == 4
        assert h.gprs[10] == int.from_bytes(b"USER", "little")

    def test_hlv_from_virtual_mode_traps_virtual_instruction(self) -> None:
        h = _make_hart()
        h.mode = RiscvMode.S
        h.is_virtual = True
        h.csrs["medeleg"].val = 1 << 22
        h.gprs[6] = NSA
        h.exec_instr(_hlv_w(10, 6))
        assert h.scause_val == 22

    def test_hsv_from_user_without_hu_traps_illegal(self) -> None:
        h = _make_hart()
        h.mode = RiscvMode.U
        h.csrs["hstatus"].val = 0
        h.gprs[6] = NSA
        h.gprs[11] = 1
        h.exec_instr(_hsv_w(6, 11))
        assert h.mcause_val == 2

    def test_implicit_guest_fault_to_m_records_metadata(self) -> None:
        h = _make_hart()
        _enable_two_stage(h)
        # 清除 VS 根页表页 GPA 0x80001000 的 G-stage 映射.
        _write_pte(h, 0x8000_6000 + 1 * 8, 0)
        h.mode = RiscvMode.M
        h.csrs["hstatus"].val = HSTATUS_SPVP
        h.gprs[6] = NSA
        h.exec_instr(_hlv_w(10, 6))
        assert h.mcause_val == 21
        assert h.mtval_val == NSA
        assert h.csrs["mtval2"].val == (0x8000_1000 + 2 * 8) >> 2
        assert h.csrs["mtinst"].val == 0x3000
        assert h.mstatus_val & MSTATUS_GVA
        assert not h.mstatus_val & MSTATUS_MPV

    def test_implicit_guest_fault_to_hs_records_metadata(self) -> None:
        h = _make_hart()
        _enable_two_stage(h)
        _write_pte(h, 0x8000_6000 + 1 * 8, 0)
        h.mode = RiscvMode.S
        h.is_virtual = False
        h.csrs["medeleg"].val = 1 << 21
        h.csrs["hstatus"].val = HSTATUS_SPVP
        h.gprs[6] = NSA
        h.exec_instr(_hlv_w(10, 6))
        assert h.scause_val == 21
        assert h.stval_val == NSA
        assert h.csrs["htval"].val == (0x8000_1000 + 2 * 8) >> 2
        assert h.csrs["htinst"].val == 0x3000
        assert h.csrs["hstatus"].val & HSTATUS_GVA

    def test_implicit_store_fault_on_ad_writeback(self) -> None:
        h = _make_hart(ISA_H + "_svadu")
        _enable_two_stage(h)
        # VS 叶子缺 A/D; G-stage 对 VS 页表页只给读与执行权限.
        _write_pte(
            h,
            0x8000_3000,
            PTE_V | PTE_R | PTE_W | PTE_X | _encode_ppn(0x80000),
        )
        _leaf(h, 0x8000_6000 + 3 * 8, 0x80003, PTE_R | PTE_X)
        h.mode = RiscvMode.M
        h.csrs["hstatus"].val = HSTATUS_SPVP
        h.gprs[6] = NSA
        h.gprs[11] = 0x1234
        h.exec_instr(_hsv_w(6, 11))
        assert h.mcause_val == 23
        assert h.mtval_val == NSA
        assert h.csrs["mtval2"].val == 0x8000_3000 >> 2
        assert h.csrs["mtinst"].val == 0x3020
        assert h.mstatus_val & MSTATUS_GVA

    def test_hlv_with_bare_vs_stage_skips_vs_permission(self) -> None:
        h = _make_hart()
        _enable_two_stage(h)
        h.vsatp_val = SATP_MODE_BARE << 60
        h.mode = RiscvMode.M
        h.csrs["hstatus"].val = HSTATUS_SPVP
        h.mem_write_phy(PA, b"BARE")
        h.gprs[6] = GPA
        h.exec_instr(_hlv_w(10, 6))
        assert h.mcause_val == 0
        assert h.gprs[10] == int.from_bytes(b"BARE", "little")

    def test_hfence_vvma_in_vs_traps_virtual_instruction(self) -> None:
        h = _make_hart()
        h.mode = RiscvMode.S
        h.is_virtual = True
        h.csrs["medeleg"].val = 1 << 22
        h.exec_instr(0x22000073)
        assert h.scause_val == 22

    def test_hfence_gvma_in_hs_with_tvm_traps_illegal(self) -> None:
        h = _make_hart()
        h.mode = RiscvMode.S
        h.mstatus_val = MSTATUS_TVM
        h.exec_instr(0x62000073)
        assert h.mcause_val == 2
