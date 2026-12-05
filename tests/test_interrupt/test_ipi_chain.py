#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""IPI delivery chain tests: cross-hart seteipnum -> SEIP -> stopi ->
claim -> clear.

Verifies the complete IMSIC IPI path at the Python level (no native batch),
then at the Emulator integration level.  Native batch is disabled by default
via conftest.py

CSR read/write: the hart's read_csr_by_name()/write_csr_by_name() methods
route AIA CSRs through the Python IMSIC backend.  CSR addresses:
  stopi  = 0xDB0  (combined S-level view, no auto-claim on read)
  stopei = 0x15C  (IMSIC S-file only, auto-claim on read)
  mtopi  = 0xFB0  (combined M-level view, no auto-claim on read)
  mtopei = 0x35C  (IMSIC M-file only, auto-claim on read)
"""

from unittest import mock

import pytest

from pyremu.core.hart import RiscvMode
from pyremu.core.priv_defs import MSTATUS_MIE
from pyremu.emulator import Emulator
from pyremu.interrupt.clint import CLINT
from pyremu.interrupt.consts import (
    IID_M_IPI,
    IID_S_IPI,
    IMSIC_EIPNUM_SET_OFF,
    IMSIC_PAGE_STRIDE,
)
from pyremu.interrupt.imsic import IMSIC
from pyremu.memory.bus import Bus
from pyremu.platform import PlatformConfig
from tests.conftest import make_test_emu
from tests.hart_helpers import make_hart, make_pmp, set_mie, set_msip

# ============================================================
#  常量
# ============================================================

_IMSIC_M_BASE = 0x2400_0000

# CSR addresses (RISC-V AIA spec)
_CSR_STOPEI = 0x15C
_CSR_MTOPEI = 0x35C
_CSR_MTOPI = 0xFB0
_CSR_STOPI = 0xDB0


# ============================================================
#  IMSIC 单元级: 完整的 IPI 生命周期 (与 Rust imsic.rs 逻辑一致)
# ============================================================


class TestIpiLifecycle:
    """Single-hart IPI lifecycle: set -> peek -> claim -> clear."""

    def test_ipi_set_peek_claim_clear(self):
        """S-file seteipnum(1) -> peek sees IID=1 -> claim clears eip."""
        imsic = IMSIC(harts_num=2, m_base_addr=_IMSIC_M_BASE)
        s_base = 2 * IMSIC_PAGE_STRIDE  # N=2, S-files after M-files
        imsic.write(s_base + IMSIC_EIPNUM_SET_OFF, (1).to_bytes(4, "little"))

        sf = imsic._file_for(0, "S")
        assert sf is not None
        assert sf.eip[0] & (1 << IID_S_IPI), "S-file eip[0] bit 1 should be set"

        peek = imsic.peek_topei(0, "S")
        assert peek != 0, f"peek_topei non-zero, got {peek}"
        assert ((peek >> 16) & 0x7FF) == IID_S_IPI

        # Claim via read_topei — clears eip
        claim = imsic.read_topei(0, "S")
        assert claim != 0
        assert imsic.peek_topei(0, "S") == 0, "after claim, peek should be 0"

    def test_peek_does_not_claim(self):
        """peek_topei should NOT clear eip — idempotent."""
        imsic = IMSIC(harts_num=1, m_base_addr=_IMSIC_M_BASE)
        s_base = 1 * IMSIC_PAGE_STRIDE
        imsic.write(s_base + IMSIC_EIPNUM_SET_OFF, (1).to_bytes(4, "little"))

        p1 = imsic.peek_topei(0, "S")
        p2 = imsic.peek_topei(0, "S")
        assert p1 == p2, "peek should be idempotent (no claim)"
        assert p1 != 0

    def test_eidelivery_zero_ipi_visible(self):
        """With eidelivery=0, IPI should still be visible via peek_topei."""
        imsic = IMSIC(harts_num=1, m_base_addr=_IMSIC_M_BASE)
        s_base = 1 * IMSIC_PAGE_STRIDE
        imsic.write(s_base + IMSIC_EIPNUM_SET_OFF, (1).to_bytes(4, "little"))
        assert imsic.peek_topei(0, "S") != 0
        assert imsic.get_pending_mip(0) & (1 << 9), "SEIP should be set"

    def test_mfile_ipi_stays_in_mfile(self):
        """M-file seteipnum + IID=1 -> stays in M-file
        (no cross-file routing)."""
        imsic = IMSIC(harts_num=2, m_base_addr=_IMSIC_M_BASE)
        imsic.write(
            0 * IMSIC_PAGE_STRIDE, (1).to_bytes(4, "little")
        )  # M-file, IID=1

        mf = imsic._file_for(0, "M")
        assert mf is not None
        assert mf.eip[0] & (1 << IID_S_IPI), "M-file eip[0] bit 1 should be set"
        assert imsic.peek_topei(0, "M") != 0, "M-file should have pending IPI"
        assert imsic.peek_topei(0, "S") == 0, (
            "S-file should have no pending IPI"
        )

    def test_external_interrupt_blocked_without_eidelivery(self):
        """External IID blocked when eidelivery=0; IPI IIDs still visible."""
        imsic = IMSIC(harts_num=1, m_base_addr=_IMSIC_M_BASE)
        s_base = 1 * IMSIC_PAGE_STRIDE
        # External IID=10 with eidelivery=0
        imsic.write(s_base + IMSIC_EIPNUM_SET_OFF, (10).to_bytes(4, "little"))
        # Should NOT be visible — peek_topei blocks external IIDs
        # without eidelivery
        assert imsic.peek_topei(0, "S") == 0, (
            "external IID blocked without eidelivery"
        )
        assert imsic.get_pending_mip(0) == 0, (
            "external IID should not set SEIP with eidelivery=0"
        )

        # But IPI (IID=1) should still be visible via IPI fast-path
        imsic.write(s_base + IMSIC_EIPNUM_SET_OFF, (1).to_bytes(4, "little"))
        assert imsic.peek_topei(0, "S") != 0, (
            "IPI visible even with eidelivery=0"
        )
        assert imsic.get_pending_mip(0) & (1 << 9), (
            "IPI should set SEIP via peek_topei fast-path"
        )


# ============================================================
#  跨 hart IPI (Python IMSIC 级别)
# ============================================================


class TestCrossHartIpi:
    """Cross-hart IPI delivery via IMSIC seteipnum."""

    def test_hart0_sends_ipi_to_hart1_sfile(self):
        """Write to hart 1's S-file seteipnum -> hart 1 sees IPI,
        hart 0 does not."""
        imsic = IMSIC(harts_num=2, m_base_addr=_IMSIC_M_BASE)
        s_base = 2 * IMSIC_PAGE_STRIDE
        target = s_base + 1 * IMSIC_PAGE_STRIDE + IMSIC_EIPNUM_SET_OFF
        imsic.write(target, (1).to_bytes(4, "little"))

        assert imsic.peek_topei(1, "S") != 0, "Hart 1 sees IPI"
        assert imsic.peek_topei(0, "S") == 0, "Hart 0 unaffected"
        assert imsic.get_pending_mip(1) & (1 << 9), "Hart 1 SEIP set"

    def test_mfile_ipi_stays_in_target_mfile(self):
        """M-file seteipnum for hart 1 + IID=1 stays in hart 1's M-file."""
        imsic = IMSIC(harts_num=2, m_base_addr=_IMSIC_M_BASE)
        target = 1 * IMSIC_PAGE_STRIDE + IMSIC_EIPNUM_SET_OFF  # hart 1 M-file
        imsic.write(target, (1).to_bytes(4, "little"))

        mf_h1 = imsic._file_for(1, "M")
        assert mf_h1 is not None
        assert mf_h1.eip[0] & (1 << IID_S_IPI)
        assert imsic.get_pending_mip(1) & (1 << 11), "hart 1 MEIP should be set"

    def test_set_ip_number_all_harts_independent(self):
        """set_ip_number to hart 2 leaves harts 0,1,3 unaffected."""
        imsic = IMSIC(harts_num=4, m_base_addr=_IMSIC_M_BASE)
        imsic.set_ip_number(2, "S", IID_S_IPI)
        assert imsic.peek_topei(2, "S") != 0
        for h in (0, 1, 3):
            assert imsic.peek_topei(h, "S") == 0, f"Hart {h} unaffected"


# ============================================================
#  CSR 级别: hart.read_csr_by_name / write_csr_by_name
# ============================================================


class TestIpiCsrLevel:
    """Integration: hart CSR path for stopi / stopei / mtopi / mtopei.

    Native batch disabled by conftest.py -> CSR ops stay in Python.
    """

    # ---- stopi (0xDB0, S-mode combined view) ----

    def test_stopi_read_after_ipi(self, make_aia_emu):
        """stopi (0xDB0) read -> IID=9 (SEI); write stopi to claim ->
        next read returns 0."""
        emu = make_aia_emu(harts_num=2)
        imsic = emu.interrupts.imsic
        h1 = emu.harts[1]
        h1.mode = RiscvMode.S
        assert imsic
        imsic.csr_write(1, "S", 0x70, 1)  # eidelivery=1
        imsic.set_ip_number(1, "S", IID_S_IPI)

        val = h1.read_csr(_CSR_STOPI)
        assert val != 0, f"stopi after IPI: expected non-zero, got {val}"
        iid = (val >> 16) & 0x7FF
        assert iid == 9, f"stopi IID: expected 9 (SEI), got {iid}"

        # Claim
        h1.write_csr(_CSR_STOPI, val)
        val2 = h1.read_csr(_CSR_STOPI)
        assert val2 == 0, f"stopi after claim: expected 0, got {val2}"

    def test_stopi_ipi_major_identity_is_sei_regression(self, make_aia_emu):
        """Regression: S-file IPI (minor 1) -> stopi returns
        major identity 9 (SEI).

        Linux 的 riscv_intc_aia_irq() 将 stopi>>16 分发给 intc domain。
        若 stopi 对 S-file IPI 返回 1 (SSI) 而非 9 (SEI)，IMSIC 模式下
        SSI 没有 handler，IPI 丢失，发送方 hart 卡死在
        smp_call_function_many_cond 等待目标 hart 应答。
        """
        emu = make_aia_emu(harts_num=2)
        imsic = emu.interrupts.imsic
        h1 = emu.harts[1]
        h1.mode = RiscvMode.S
        assert imsic
        imsic.csr_write(1, "S", 0x70, 1)  # eidelivery=1
        imsic.set_ip_number(1, "S", IID_S_IPI)

        # stopi must report the MAJOR identity (SEI=9), not the minor (1).
        stopi = h1.read_csr(_CSR_STOPI)
        assert ((stopi >> 16) & 0x7FF) == 9, (
            f"stopi>>16 must be SEI (9) for the S-file IPI, "
            f"got {(stopi >> 16) & 0x7FF}"
        )

        # stopei must still reveal the MINOR identity (1 = IPI).
        stopei = h1.read_csr(_CSR_STOPEI)
        assert ((stopei >> 16) & 0x7FF) == IID_S_IPI, (
            f"stopei>>16 must be the minor IPI identity (1), "
            f"got {(stopei >> 16) & 0x7FF}"
        )

    def test_stopi_read_idempotent_no_auto_claim(self, make_aia_emu):
        """stopi read does NOT auto-claim —
        same IID returned on repeated reads."""
        emu = make_aia_emu(harts_num=1)
        imsic = emu.interrupts.imsic
        h = emu.harts[0]
        h.mode = RiscvMode.S
        assert imsic
        imsic.csr_write(0, "S", 0x70, 1)
        imsic.set_ip_number(0, "S", IID_S_IPI)

        v1 = h.read_csr(_CSR_STOPI)
        v2 = h.read_csr(_CSR_STOPI)
        assert v1 == v2, "stopi read should be idempotent"
        assert v1 != 0

    def test_stopi_zero_when_no_interrupts(self, make_aia_emu):
        """stopi returns 0 when no interrupts are pending."""
        emu = make_aia_emu(harts_num=1)
        h = emu.harts[0]
        h.mode = RiscvMode.S
        h.mip_val = 0
        h.csrs["mie"].val = 0

        val = h.read_csr(_CSR_STOPI)
        assert val == 0, f"stopi with no interrupts should be 0, got {val}"

    # ---- stopei (0x15C, IMSIC S-file only, auto-claim on read) ----

    def test_stopei_read_auto_claims(self, make_aia_emu):
        """stopei (0x15C) read auto-claims: second read returns 0."""
        emu = make_aia_emu(harts_num=1)
        imsic = emu.interrupts.imsic
        h = emu.harts[0]
        h.mode = RiscvMode.S
        assert imsic
        imsic.csr_write(0, "S", 0x70, 1)  # eidelivery=1
        imsic.set_ip_number(0, "S", IID_S_IPI)

        v1 = h.read_csr(_CSR_STOPEI)
        assert v1 != 0, f"first stopei: expected non-zero, got {v1}"
        v2 = h.read_csr(_CSR_STOPEI)
        assert v2 == 0, f"second stopei (auto-claimed): expected 0, got {v2}"

    # ---- mtopi (0xFB0, M-mode combined view) ----

    def test_mtopi_read_after_mfile_ipi(self, make_aia_emu):
        """mtopi (0xFB0) sees IID=11 (MEI) for M-mode IPI (minor 3)."""
        emu = make_aia_emu(harts_num=1)
        imsic = emu.interrupts.imsic
        h = emu.harts[0]
        h.mode = RiscvMode.M
        assert imsic
        imsic.csr_write(0, "M", 0x70, 1)  # eidelivery=1
        imsic.set_ip_number(0, "M", IID_M_IPI)

        val = h.read_csr(_CSR_MTOPI)
        iid = (val >> 16) & 0x7FF
        assert iid == 11, f"mtopi: expected IID=11 (MEI), got {iid}"

    # ---- mtopei (0x35C, IMSIC M-file only, auto-claim on read) ----

    def test_mtopei_read_auto_claims(self, make_aia_emu):
        """mtopei (0x35C) read auto-claims IMSIC M-file."""
        emu = make_aia_emu(harts_num=1)
        imsic = emu.interrupts.imsic
        h = emu.harts[0]
        h.mode = RiscvMode.M

        assert imsic
        imsic.csr_write(0, "M", 0x70, 1)
        imsic.set_ip_number(0, "M", IID_M_IPI)
        v1 = h.read_csr(_CSR_MTOPEI)
        assert v1 != 0
        v2 = h.read_csr(_CSR_MTOPEI)
        assert v2 == 0, "mtopei auto-claim: second read should be 0"

    # ---- Integration: IPI -> trap ----

    def test_ipi_raises_seip_trap(self, make_aia_emu):
        """set_ip_number -> check_pending_interrupts fires for target hart."""

        emu = make_aia_emu(harts_num=2)
        imsic = emu.interrupts.imsic
        h1 = emu.harts[1]
        h1.mode = RiscvMode.S

        # mie CSR (interrupt enable), not mstatus.MIE (global enable)
        h1.csrs["mie"].val = 1 << 9  # SEIE
        assert h1.mie_val & (1 << 9), "SEIE should be set in mie CSR"
        assert imsic
        imsic.set_ip_number(1, "S", IID_S_IPI)

        # check_pending_interrupts returns True if a trap was delivered
        result = h1.check_pending_interrupts()
        assert result, "check_pending_interrupts should deliver SEI trap"

        # After delivery, mcause should reflect SEI
        mcause = h1.csrs["mcause"].val
        assert (mcause & 0x7FFFFFFFFFFFFFFF) == 9, (
            f"mcause should be 9 (SEI), got {mcause}"
        )


# ============================================================
#  CSR 状态一致性 (eidelivery / eie / eip 通过 CSR 读写)
# ============================================================


class TestCsrStateConsistency:
    """IMSIC register readback through CSR indirect access."""

    def test_eidelivery_roundtrip(self):
        """miselect=0x70 -> mireg write 1 -> mireg read 1."""
        imsic = IMSIC(harts_num=1, m_base_addr=_IMSIC_M_BASE)
        imsic.csr_write(0, "M", 0x70, 1)
        assert imsic.csr_read(0, "M", 0x70) == 1

        imsic.csr_write(0, "S", 0x70, 1)
        assert imsic.csr_read(0, "S", 0x70) == 1

    def test_eie_roundtrip_through_csr(self):
        """miselect=0xC0 -> mireg write -> mireg read."""
        imsic = IMSIC(harts_num=1, m_base_addr=_IMSIC_M_BASE)
        imsic.csr_write(0, "M", 0xC0, 0xDEAD)
        assert imsic.csr_read(0, "M", 0xC0) == 0xDEAD

    def test_eip_visible_through_csr_after_seteipnum(self):
        """seteipnum -> eip visible via mireg read."""
        imsic = IMSIC(harts_num=1, m_base_addr=_IMSIC_M_BASE)
        imsic.csr_write(0, "M", 0x70, 1)  # eidelivery=1
        imsic.set_ip_number(0, "M", 3)

        val = imsic.csr_read(0, "M", 0x80)  # eip[0]
        assert val & (1 << 3), f"eip bit 3 should be visible, got {val:#x}"

    def test_eie_controls_external_interrupt_visibility(self):
        """External interrupt needs eie: topei returns 0 when eie bit is
        clear."""
        imsic = IMSIC(harts_num=1, m_base_addr=_IMSIC_M_BASE)
        imsic.csr_write(0, "M", 0x70, 1)  # eidelivery=1
        imsic.set_ip_number(0, "M", 10)  # external IID=10

        # eie[0] bit 10 is clear -> peek_topei should return 0
        assert imsic.peek_topei(0, "M") == 0, "external IID blocked without eie"

        # Set eie for bit 10
        imsic.csr_write(0, "M", 0xC0, 1 << 10)
        assert imsic.peek_topei(0, "M") != 0, (
            "external IID visible with eie set"
        )


# ============================================================
#  DTB 布局验证: IMSIC 地址解码一致性
# ============================================================


class TestImsicAddressing:
    """IMSIC MMIO 地址解码: DTB reg 与 decode_imsic_addr 一致."""

    def test_mfile_offset_maps_to_correct_hart(self):
        """M-file offset = hart_id * 0x1000 -> correct (hart_id, M-file)."""
        imsic = IMSIC(harts_num=4, m_base_addr=_IMSIC_M_BASE)
        # _resolve maps MMIO offset -> (hart_id, file, file_off)
        for h in range(4):
            off = h * IMSIC_PAGE_STRIDE
            resolved = imsic._resolve_mmio_ofs(off)
            assert resolved is not None
            hart_id, file, file_off = resolved
            assert hart_id == h, (
                f"offset {off:#x} -> hart {hart_id}, expected {h}"
            )
            assert file_off == 0, (
                f"offset {off:#x} -> file_off {file_off}, expected 0"
            )

    def test_sfile_offset_maps_to_correct_hart(self):
        """S-file offset = N*0x1000 + hart_id * 0x1000 ->
        correct (hart_id, S-file)."""
        harts_num = 4
        imsic = IMSIC(harts_num=harts_num, m_base_addr=_IMSIC_M_BASE)
        for h in range(harts_num):
            off = harts_num * IMSIC_PAGE_STRIDE + h * IMSIC_PAGE_STRIDE
            resolved = imsic._resolve_mmio_ofs(off)
            assert resolved is not None
            hart_id, file, file_off = resolved
            assert hart_id == h, (
                f"S-file offset {off:#x} -> hart {hart_id}, expected {h}"
            )
            assert file_off == 0


# ============================================================
#  多 hart 间 IPI: Emulator 级投递与 trap 上下文
# ============================================================


class TestEmulatorIPI:
    """多 hart 间 IPI (核间中断) — 参数化 hart 数量, 多目标同时接收."""

    @staticmethod
    def _ipi_targets(harts_num: int, max_targets: int = 3):
        """返回应开启中断的 target hart 列表 (跳过 hart 0)."""
        return list(range(1, min(harts_num, max_targets + 1)))

    # fmt: off
    @pytest.mark.parametrize("harts_num", [4, 8, 9, 10, 12, 16])
    # fmt: on
    def test_ipi_pending_detection(self, harts_num: int):
        """CLINT send_ipi -> 多个目标 hart 同时检测到待处理 MSIP."""
        emu = Emulator(
            harts_num=harts_num,
            prog_cnt=0x1000,
            ram_base=0,
            ram_size=0x6000,
        )
        emu.load_code(0x1000, b"\x13\x00\x00\x00" * 10)

        targets = self._ipi_targets(harts_num)
        assert len(targets) >= 2, f"需要至少 2 个 target, harts_num={harts_num}"

        for tid in targets:
            emu.harts[tid].mie = True
            emu.harts[tid].csrs["mie"].val = 1 << 3  # MSIE
            emu.harts[tid].csrs["mtvec"].val = 0x80000000

        # 向所有 target hart 发送 IPI
        for tid in targets:
            emu.interrupts.clint.send_ipi(tid)

        # 每个 target 都应检测到 MSIP
        for tid in targets:
            interrupted = emu.harts[tid].check_pending_interrupts()
            assert interrupted, (
                f"hart {tid} 应检测到 MSIP "
                f"(harts_num={harts_num})"
            )

        # hart 0 未开启 MSIE, check 应返回 False (中断不使能)
        emu.harts[0].mie = True
        emu.harts[0].csrs["mie"].val = 0  # 无任何使能位
        assert not emu.harts[0].check_pending_interrupts(), (
            f"hart 0 未使能 MSIE, 不应检测到中断 (harts_num={harts_num})"
        )

    # fmt: off
    @pytest.mark.parametrize("harts_num", [4, 8, 9, 10, 12, 16])
    # fmt: on
    def test_ipi_diverges_hart_pc(self, harts_num: int):
        """多目标 hart 收到 IPI 后跳转 mtvec; 未开启中断的 hart 正常推进 PC."""
        emu = Emulator(
            harts_num=harts_num,
            prog_cnt=0x1000,
            ram_base=0,
            ram_size=0x6000,
        )
        emu.load_code(0x1000, b"\x13\x00\x00\x00" * 10)

        for h in emu.harts:
            assert h.pc == 0x1000

        targets = self._ipi_targets(harts_num)
        for tid in targets:
            emu.harts[tid].mie = True
            emu.harts[tid].csrs["mie"].val = 1 << 3
            emu.harts[tid].csrs["mtvec"].val = 0x80000000

        for tid in targets:
            emu.interrupts.clint.send_ipi(tid)

        emu.step()

        # targets: PC 应跳转到 mtvec
        for tid in targets:
            assert emu.harts[tid].pc == 0x80000000, (
                f"hart {tid} 应跳转到 mtvec (harts_num={harts_num}), "
                f"PC={emu.harts[tid].pc:#x}"
            )

        # hart 0 (未开启中断): PC 正常 +4
        assert emu.harts[0].pc == 0x1004, (
            f"hart 0 应正常推进 PC (harts_num={harts_num})"
        )

        # 编号最大的非 target hart (若存在): PC 也应正常 +4
        non_target = targets[-1] + 1
        if non_target < harts_num:
            assert emu.harts[non_target].pc == 0x1004, (
                f"hart {non_target} (非 target) 应正常推进 PC "
                f"(harts_num={harts_num})"
            )

    # fmt: off
    @pytest.mark.parametrize("harts_num", [4, 8, 9, 10, 12, 16])
    # fmt: on
    def test_ipi_causes_trap_context_save(self, harts_num: int):
        """多 target 同时收 IPI, 每个 hart 的 mepc/mcause/MIE 独立正确."""
        emu = Emulator(
            harts_num=harts_num,
            prog_cnt=0x1000,
            ram_base=0,
            ram_size=0x6000,
        )
        emu.load_code(0x1000, b"\x13\x00\x00\x00" * 10)

        targets = self._ipi_targets(harts_num)
        saved_pcs = {}
        for tid in targets:
            h = emu.harts[tid]
            h.mie = True
            h.csrs["mie"].val = 1 << 3
            h.csrs["mtvec"].val = 0x80000000
            saved_pcs[tid] = h.pc  # 0x1000

        for tid in targets:
            emu.interrupts.clint.send_ipi(tid)

        emu.step()

        for tid in targets:
            h = emu.harts[tid]
            next_pc = saved_pcs[tid] + 4  # 0x1004
            assert h.mepc_val == next_pc, (
                f"hart {tid}: mepc 应={next_pc:#x}, 实际={h.mepc_val:#x}"
            )
            assert h.mie is False, f"hart {tid}: 进入 trap 后 MIE 应清零"
            assert (h.mcause_val >> 63) & 1 == 1, (
                f"hart {tid}: mcause bit63 应置位 (中断)"
            )
            assert (h.mcause_val & ~(1 << 63)) == 3, (
                f"hart {tid}: mcause code 应为 3 (MSI)"
            )

        # hart 0 没有中断使能, 不应 trap
        assert emu.harts[0].mcause_val == 0, (
            f"hart 0 不应 trap (harts_num={harts_num})"
        )


class TestCrossHartMsip:
    """Hart 0 通过 CLINT 向 Hart 1 发送 MSIP."""

    def test_msip_write_target_sees_pending(self):
        clint = CLINT(harts_num=2)
        set_msip(clint, 1, 1)
        has_pending, bits, _ = clint.check_interrupt(1)
        assert has_pending, "MSIP[1]=1 时 check_interrupt(1) 应为 True"
        assert bits & (1 << 3), f"MSIP bit missing: {bits:#x}"

    def test_msip_clear_target_sees_clear(self):
        clint = CLINT(harts_num=2)
        set_msip(clint, 1, 1)
        assert clint.check_interrupt(1)[0]
        set_msip(clint, 1, 0)
        assert not clint.check_interrupt(1)[0], "清除后仍 pending"

    def test_msip_native_roundtrip(self):
        """Rust batch 中 MSIP 状态经 marshall/unmarshall 保持一致."""
        cfg = PlatformConfig(
            harts_num=2,
            ram_base=0x80000000,
            ram_size=128 * 1024 * 1024,
        )
        emu = Emulator(cfg)
        set_msip(emu.interrupts.clint, 1, 1)
        emu.step()
        msip = emu.interrupts.clint._msip[1]
        assert msip == 1, f"MSIP[1]={msip}"

    def test_msip_reset_during_batch_survives_unmarshall(self):
        """batch 期间新 IPI 的电平必须保留到下一轮, 不得被旧电平清除.

        旧实现以 batch 前的 MSIP 电平清除 CLINT._msip, 而该电平在 batch 开始前
        已挂起。若 batch 执行期间旧 IPI 的 handler 写 0 清除电平, 随后另一 hart
        写入新 IPI 使电平重新置 1, 而目标 hart 的 sync_msip 尚未消费该电平且
        mip.MSIP 为 0, 则该新 IPI 被一并清除, 发送方永远自旋在 OpenSBI tlb_sync
        等待确认, 形成 TLB-shootdown 死锁。
        """
        cfg = PlatformConfig(
            harts_num=2,
            ram_base=0x80000000,
            ram_size=64 * 1024 * 1024,
        )
        emu = Emulator(cfg, bootargs="")

        # 旧 IPI: 加速执行前 CLINT MSIP[1] 已挂起,
        # 旧代码 _pre_speedup_msip[1] 为 1
        emu.interrupts.clint._msip[1] = 1

        def _stub_batch(*_args, **_kwargs):
            # 模拟 Rust 加速执行结果:
            # 1) 目标 hart 1 的 handler 写 0 清除旧 MSIP
            # 2) 随后另一 hart 写入新 IPI, msip 数组电平位重新置 1
            # 3) 目标 hart 的 sync_msip 尚未消费该电平, mip.MSIP 保持 0
            emu._native.clint_msip_arr[1] = 1
            emu._native.hart_states[1].mip &= ~(1 << 3)

        with mock.patch(
            "pyremu.emu.native.run_parallel", side_effect=_stub_batch
        ):
            emu._speedup_for_cmd_step(emu.harts)

        assert emu.interrupts.clint._msip[1] == 1, (
            "batch 期间新到达的 MSIP 电平必须保留到下一轮 batch 投递"
        )


class TestMsipClearViaMemWritePhy:
    """验证固件通过 MMIO 写 (sw zero, CLINT_BASE) 清除 MSIP 的完整路径.

    真实场景: OpenSBI 的 mswi_ipi_clear() 调用 writel_relaxed(0, &msip[hartid])
    -> MMIO 写 -> mem_write -> mem_write_phy -> Bus.write -> CLINT.write.
    现有测试直接调 clint.clear_ipi() 绕过了这条路径,
    无法暴露 Bus/CLINT 层路由 bug (如 Sv39 翻译导致 PA 错位).
    """

    def test_msip_clear_via_bus_write(self):
        """通过 Bus.write 写 CLINT MSIP=0 后, 再次检查挂起中断不再投递."""
        bus = Bus(ram_base=0x80000000, ram_size=128 * 1024 * 1024)
        clint = CLINT(harts_num=2)
        bus.add_device(0x02000000, clint)
        h0 = make_hart(0, bus, clint, make_pmp())

        h0.mode = RiscvMode.M
        h0.mstatus_val |= MSTATUS_MIE
        set_mie(h0, 1 << 3)
        h0.csrs["mtvec"].val = 0x80000000

        # 固件写 CLINT MSIP=1 (32-bit MMIO)
        bus.write(0x02000000, (1).to_bytes(4, "little"))
        assert clint._msip[0] == 1, "Bus.write 应置位 CLINT MSIP[0]"

        # 中断投递
        assert h0.check_pending_interrupts(), "MSIP=1 应触发中断"

        # 模拟 handler: 固件写 CLINT MSIP=0
        bus.write(0x02000000, (0).to_bytes(4, "little"))
        assert clint._msip[0] == 0, "Bus.write 应清零 CLINT MSIP[0]"

        # mret 恢复 MIE
        h0._csr_write_raw("mstatus", h0.mstatus_val | MSTATUS_MIE)

        assert not h0.check_pending_interrupts(), (
            "Bus.write 清零 MSIP 后不应再投递 (旧 bug: CLINT 未收到清零写入)"
        )

    def test_msip_clear_viamem_write_phy(self):
        """通过 mem_write_phy 写 CLINT MSIP=0 后, 再次检查挂起中断不再投递.

        这是 OpenSBI 代码在模拟器中实际走过的路径: mem_write_phy(PA, data)
        再经 Bus.write 到 CLINT.write. 专用于检测 mem_write_phy/Bus 层路由缺陷.
        """
        bus = Bus(ram_base=0x80000000, ram_size=128 * 1024 * 1024)
        clint = CLINT(harts_num=2)
        bus.add_device(0x02000000, clint)
        h0 = make_hart(0, bus, clint, make_pmp())

        h0.mode = RiscvMode.M
        h0.mstatus_val |= MSTATUS_MIE
        set_mie(h0, 1 << 3)
        h0.csrs["mtvec"].val = 0x80000000
        assert h0.mem_write_phy is not None
        # 通过 mem_write_phy 置位 MSIP (模拟固件 sw 指令)
        h0.mem_write_phy(0x02000000, (1).to_bytes(4, "little"))
        assert clint._msip[0] == 1, "mem_write_phy 应置位 CLINT MSIP[0]"

        # 中断投递
        assert h0.check_pending_interrupts(), "MSIP=1 应触发中断"

        # 模拟 handler: 通过 mem_write_phy 清零
        h0.mem_write_phy(0x02000000, (0).to_bytes(4, "little"))
        assert clint._msip[0] == 0, "mem_write_phy 应清零 CLINT MSIP[0]"

        # mret 恢复 MIE
        h0._csr_write_raw("mstatus", h0.mstatus_val | MSTATUS_MIE)

        assert not h0.check_pending_interrupts(), (
            "mem_write_phy 清零 MSIP 后不应再投递"
        )

    def test_msip_clear_preserves_mtip(self):
        """清零 MSIP 时不应影响 MTIP 等其他中断位."""
        bus = Bus(ram_base=0x80000000, ram_size=128 * 1024 * 1024)
        clint = CLINT(harts_num=2)
        bus.add_device(0x02000000, clint)
        h0 = make_hart(0, bus, clint, make_pmp())

        h0.mode = RiscvMode.M
        h0.mstatus_val |= MSTATUS_MIE
        set_mie(h0, (1 << 3) | (1 << 7))  # MSIE + MTIE
        h0.csrs["mtvec"].val = 0x80000000
        assert h0.mem_write_phy is not None
        # 同时置位 MSIP 和 MTIP
        h0.mem_write_phy(0x02000000, (1).to_bytes(4, "little"))
        clint._mtimecmp[0] = 100
        clint._mtime = 200

        # 验证两者都 pending
        _, mip_bits, _ = clint.check_interrupt(0)
        assert mip_bits & (1 << 3), "MSIP 应 pending"
        assert mip_bits & (1 << 7), "MTIP 应 pending"

        # 投递 MSIP (优先级高于 MTIP)
        assert h0.check_pending_interrupts(), "应投递 MSIP"

        # handler 清零 MSIP
        h0.mem_write_phy(0x02000000, (0).to_bytes(4, "little"))

        # mret 恢复 MIE
        h0._csr_write_raw("mstatus", h0.mstatus_val | MSTATUS_MIE)

        # MSIP 不再投递, 但 MTIP 仍应 pending
        assert h0.check_pending_interrupts(), (
            "清零 MSIP 后 MTIP 仍应 pending, 应投递 MTIP"
        )

    def test_msip_double_set_clear_viamem_write_phy(self):
        """连续两次 MSIP 置位后清零, 每次清零后都不应重入."""
        bus = Bus(ram_base=0x80000000, ram_size=128 * 1024 * 1024)
        clint = CLINT(harts_num=2)
        bus.add_device(0x02000000, clint)
        h0 = make_hart(0, bus, clint, make_pmp())

        h0.mode = RiscvMode.M
        h0.mstatus_val |= MSTATUS_MIE
        set_mie(h0, 1 << 3)
        h0.csrs["mtvec"].val = 0x80000000

        assert h0.mem_write_phy, "null function as mem_write_phy"
        for round_num in range(3):
            # 置位
            h0.mem_write_phy(0x02000000, (1).to_bytes(4, "little"))
            assert h0.check_pending_interrupts(), (
                f"第{round_num}轮: 应投递 MSIP"
            )

            # 清零
            h0.mem_write_phy(0x02000000, (0).to_bytes(4, "little"))
            h0._csr_write_raw("mstatus", h0.mstatus_val | MSTATUS_MIE)

            assert not h0.check_pending_interrupts(), (
                f"第{round_num}轮: 清零后不应重入 "
                f"(mip={h0._csr_read_raw('mip'):#x})"
            )

    def test_msip_clear_must_go_through_bus_not_skip(self):
        """验证 mem_write_phy 到 Bus.write 的路由未被绕过.

        如果 mem_write_phy 没有正确调用 Bus.write, CLINT 不会收到清零,
        这是本次诊断发现的实际缺陷路径.
        """
        bus = Bus(ram_base=0x80000000, ram_size=128 * 1024 * 1024)
        clint = CLINT(harts_num=2)
        bus.add_device(0x02000000, clint)
        h0 = make_hart(0, bus, clint, make_pmp())

        h0.mode = RiscvMode.M
        h0.mstatus_val |= MSTATUS_MIE
        set_mie(h0, 1 << 3)
        h0.csrs["mtvec"].val = 0x80000000

        # 通过 CLINT 直接写 (不走 Bus)
        clint._msip[0] = 1
        assert h0.check_pending_interrupts(), "应投递 MSIP"
        assert h0.mem_write_phy, "null function as mem_write_phy"
        # handler: 通过 mem_write_phy 清零 (走 Bus 路由)
        h0.mem_write_phy(0x02000000, (0).to_bytes(4, "little"))

        # 验证 CLINT 确实收到了清零
        assert clint._msip[0] == 0, (
            "mem_write_phy(CLINT_BASE, 0) 必须使 CLINT._msip[0]=0. "
            "若 mem_write_phy 未正确路由到 Bus -> CLINT.write, 此断言失败."
        )

        # 恢复 MIE 后不应再投递
        h0._csr_write_raw("mstatus", h0.mstatus_val | MSTATUS_MIE)
        assert not h0.check_pending_interrupts(), (
            "mem_write_phy 清零 CLINT 后不应重入"
        )


class TestCrossHartMemWritePhyIpi:
    """跨 hart IPI 完整流程: 通过 mem_write_phy 发/清 IPI."""

    def test_cross_hart_ipi_viamem_write_phy(self):
        """Hart 0 通过 mem_write_phy 发 IPI, Hart 1 收到后清除, 不重入."""
        bus = Bus(ram_base=0x80000000, ram_size=128 * 1024 * 1024)
        clint = CLINT(harts_num=2)
        bus.add_device(0x02000000, clint)
        h0 = make_hart(0, bus, clint, make_pmp())
        h1 = make_hart(1, bus, clint, make_pmp())
        assert h0.mem_write_phy and h1.mem_write_phy, (
            "null function as mem_write_phy"
        )
        for h in [h0, h1]:
            h.mode = RiscvMode.M
            h.mstatus_val |= MSTATUS_MIE
            set_mie(h, 1 << 3)
            h.csrs["mtvec"].val = 0x80000000

        # Hart 0 通过 MMIO 写 CLINT MSIP[1] (模拟 OpenSBI sbi_ipi_raw_send)
        h0.mem_write_phy(0x02000004, (1).to_bytes(4, "little"))
        assert clint._msip[1] == 1, "Hart 1 的 MSIP 应被置位"

        # Hart 1 收到中断
        assert h1.check_pending_interrupts(), "Hart 1 应收到 MSIP"

        # Hart 1 handler: 通过 MMIO 清除 MSIP[1]
        h1.mem_write_phy(0x02000004, (0).to_bytes(4, "little"))
        assert clint._msip[1] == 0, "Hart 1 的 MSIP 应被清零"

        h1._csr_write_raw("mstatus", h1.mstatus_val | MSTATUS_MIE)

        # Hart 1 不再重入
        assert not h1.check_pending_interrupts(), "Hart 1 清零后不应重入"
        # Hart 0 不受影响
        assert (h0._csr_read_raw("mip") & (1 << 3)) == 0, "Hart 0 不应被污染"


@pytest.mark.parametrize(
    "use_native",
    [
        pytest.param(True, id="native"),
    ],
)
class TestMsipClearBothPaths:
    """验证 MSIP 中断投递后 CLINT MSIP 清零 — Python / Rust 路径一致.

    若加速执行批次路径的 ``check_and_deliver_interrupt`` 未在投递 MSIP
    后清除 CLINT 硬件源, mip.MSIP 将保持为 1, mret 后立即重入, 形成风暴.
    """

    # CLINT base address for MSIP clear in the handler.
    CLINT_BASE = 0x02000000

    @staticmethod
    def _setup_msip_handler(emu: Emulator):
        """放置 MSIP handler @ mtvec, 配置 M-mode + MSIE + MIE.

        真实 RISC-V 硬件要求 M-mode handler 在 MRET 之前写 0 到 CLINT MSIP
        以撤销电平触发的中断线。bare mret 不满足此要求 —— CLINT MSIP 保持 1,
        每次指令边界 sync_msip 重新断言 mip.MSIP, 形成无限重入风暴。
        """
        h = emu.harts[0]
        # Handler @ 0x80000000:
        #   lui  t0, 0x02000     -> t0 = 0x02000000 (CLINT base)
        #   sw   x0, 0(t0)       -> CLINT MSIP[hart0] = 0  (清除硬件源)
        #   mret                  -> 返回被中断的代码
        emu.bus.write_ram_direct(0x80000000, (0x020002B7).to_bytes(4, "little"))
        emu.bus.write_ram_direct(0x80000004, (0x0002A023).to_bytes(4, "little"))
        emu.bus.write_ram_direct(0x80000008, (0x30200073).to_bytes(4, "little"))
        h.csrs["mtvec"].val = 0x80000000
        h.mode = RiscvMode.M
        h.mstatus_val |= MSTATUS_MIE  # 全局中断使能
        set_mie(h, 1 << 3)  # MSIE
        h.pc = 0x8000000C  # 用户代码起点 (handler 占 12 bytes)

    def test_msip_cleared_after_delivery(self, use_native):
        """MSIP 投递后 clint._msip 和 mip.MSIP 均应清零."""
        emu = make_test_emu(ram_size=1024 * 1024)
        self._setup_msip_handler(emu)
        h = emu.harts[0]

        # WFI @ 0x8000000C — 作为 batch 的自然出口, 避免无界自旋
        emu.bus.write_ram_direct(0x8000000C, (0x10500073).to_bytes(4, "little"))

        # 触发 MSIP
        emu.interrupts.clint._msip[0] = 1

        # 单条指令的次序: WFI 取中断 -> handler 的 lui -> handler 的 sw 写 0.
        # 投递本身不改变硬件源, 处理程序写 0 之后 mip.MSIP 才随之清零.
        emu.step()
        assert emu.interrupts.clint._msip[0] == 1, (
            f"[{use_native}] 投递不改变 CLINT 的 MSIP, "
            f"实际={emu.interrupts.clint._msip[0]}"
        )
        emu.step()
        emu.step()

        assert emu.interrupts.clint._msip[0] == 0, (
            f"[{use_native}] MSIP 投递后 clint._msip[0] 应为 0"
        )
        assert (h._csr_read_raw("mip") & (1 << 3)) == 0, (
            f"[{use_native}] MSIP 投递后 mip.MSIP 应为 0"
        )

    def test_no_spurious_reentry(self, use_native):
        """MSIP 投递后 hart 未被 halted (无连续重入风暴)."""
        emu = make_test_emu(ram_size=1024 * 1024)
        self._setup_msip_handler(emu)
        h = emu.harts[0]

        # WFI @ 0x8000000C — batch 的自然出口
        emu.bus.write_ram_direct(0x8000000C, (0x10500073).to_bytes(4, "little"))

        emu.interrupts.clint._msip[0] = 1

        emu.step()

        assert not h._halted, (
            f"[{use_native}] MSIP 投递后不应 halted (风暴检测触发了?)"
        )
