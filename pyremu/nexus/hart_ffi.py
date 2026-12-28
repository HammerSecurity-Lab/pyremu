#!/usr/bin/env python3
# -*- encoding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""hart 与加速执行引擎之间的状态编组.

结构体布局由 ``pyremu/_native/defs_aux.py`` 从 Rust 侧 DI 元数据生成.
本模块的方法以 hart 自身为接收者, 由 ``pyremu.emu.hart`` 的 Hart 组合进来.
"""

from __future__ import annotations

from enum import IntEnum

from pyremu.core.priv_defs import RiscvMode
from pyremu.lib import HartState
from pyremu.utils.isa import encode_isa_ext_bits

# 线格式中的 u8 特权级取值到 RiscvMode 的映射.
_MODE_FROM_U8: dict[int, RiscvMode] = {
    0: RiscvMode.U,
    1: RiscvMode.S,
    2: RiscvMode.H,
    3: RiscvMode.M,
}


class ExitReason(IntEnum):
    """加速执行的退出原因, 取值必须与 Rust 侧一致."""

    NORMAL = 0
    TRAP = 1
    MMIO = 2
    ECALL = 3
    EBREAK = 4
    WFI_WAIT = 5
    # 取指的目标物理地址不属于主存: 引擎只从主存读取指令字节, 本轮退出后由
    # Python 取指; 目标属于设备内存范围时读取设备的存储, 属于空洞时投递访问故障
    NOT_MAINRAM = 6
    BREAKPOINT = 7
    TIMEOUT = 8


class HartFfiOps:
    """把本 hart 的状态与 Rust ``HartState`` 互相拷贝."""

    def marshall_to(self, state: HartState) -> None:
        """把本 hart 的状态写入 Rust ``HartState``."""
        state.gprs[:] = self.gprs

        state.mstatus = self.mstatus_val
        state.mtvec = self.csrs["mtvec"].val
        state.stvec = self.csrs["stvec"].val
        state.mepc = self.mepc_val
        state.sepc = self.sepc_val
        state.mcause = self.mcause_val
        state.scause = self.scause_val
        state.mtval = self.mtval_val
        state.stval = self.stval_val
        state.satp = self.satp_val
        state.mie = self.mie_val
        # mip 的存储值只含硬件驱动的位; 软件位 SEIP 单独编组, 由引擎在读出时
        # 取或.
        state.mip = self.mip_raw_val
        state.software_seip = self._software_seip
        state.medeleg = self.csrs["medeleg"].val
        state.mideleg = self.csrs["mideleg"].val

        state.pc = self.pc
        state.exec.mode = self.mode.value
        state.exec.mmu_mode = self.mmu_mode

        self._marshall_h(state)

        state.reservation.valid = int(self.reservation_valid)
        state.reservation.addr = self.reservation_addr
        state.reservation.value = self._reservation_value

        state.exec.waiting = int(self._waiting)
        state.exec.wfi_woken = int(self._wfi_woken)
        state.exec.halted = int(self._halted)

        state.exec.mdid = self.mdid_val
        state.exec.pmpsplit = self.pmpsplit_val

        state.mscratch = self.csrs["mscratch"].val
        state.sscratch = self.csrs["sscratch"].val
        state.mhartid = self.csrs["mhartid"].val
        state.mcounteren = self.csrs["mcounteren"].val
        state.scounteren = (
            self.csrs["scounteren"].val if "scounteren" in self.csrs else 0
        )
        state.timer.stimecmp = (
            self.csrs["stimecmp"].val if "stimecmp" in self.csrs else 0
        )

        # 直接拷贝, 不经写入路径重算: 引擎的写入路径已在写入时刻固定截止点,
        # 经写入路径重算会把它置 0
        state.timer.stip_deadline = self._stip_deadline
        state.timer.mtip_deadline = self._mtip_deadline

        state.total_instrs = self._total_instrs

        state.fp.fprs[:] = self.fpr_bits
        state.fp.fcsr = self.csrs["fcsr"].val & 0xFF

        self._marshall_imsic(state)

    def unmarshall_from(self, state: HartState) -> None:
        """把 Rust ``HartState`` 写回本 hart."""
        self.gprs.assign(state.gprs[:])

        self.mstatus_val = state.mstatus
        self.csrs["mtvec"].val = state.mtvec
        self.csrs["stvec"].val = state.stvec
        self.mepc_val = state.mepc
        self.sepc_val = state.sepc
        self.mcause_val = state.mcause
        self.scause_val = state.scause
        self.mtval_val = state.mtval
        self.stval_val = state.stval
        # satp 取值与 Python 侧一致时保持指令 TLB 与数据 TLB 的既有条目;
        # 取值不同时经 satp_val 写回, 该属性写入时刷新两个 TLB.
        if state.satp != self.csrs["satp"].val:
            self.satp_val = state.satp
        self._csr_write_raw("mie", state.mie)
        self._csr_write_raw("mip", state.mip)
        self._software_seip = state.software_seip & 1
        self.csrs["medeleg"].val = state.medeleg
        self.csrs["mideleg"].val = state.mideleg

        self.pc = state.pc
        self.mode = _MODE_FROM_U8.get(state.exec.mode, RiscvMode.M)
        self._mmu_mode = state.exec.mmu_mode

        self._unmarshall_h(state)

        self._reservation_valid = state.reservation.valid != 0
        self._reservation_addr = state.reservation.addr
        self._reservation_value = state.reservation.value

        self._waiting = state.exec.waiting != 0
        self._wfi_woken = state.exec.wfi_woken != 0
        self._halted = state.exec.halted != 0

        self.mdid_val = state.exec.mdid
        self.pmpsplit_val = state.exec.pmpsplit

        # TLB 计数只读出, 由引擎自身累加
        self._speedup_itlb_hits = state.tlb.itlb_hits
        self._speedup_itlb_misses = state.tlb.itlb_misses
        self._speedup_dtlb_hits = state.tlb.dtlb_hits
        self._speedup_dtlb_misses = state.tlb.dtlb_misses

        self.csrs["mscratch"].val = state.mscratch
        self.csrs["sscratch"].val = state.sscratch
        self.csrs["mhartid"].val = state.mhartid
        self.csrs["mcounteren"].val = state.mcounteren
        if "scounteren" in self.csrs:
            self.csrs["scounteren"].val = state.scounteren
        self._csr_write_raw("stimecmp", state.timer.stimecmp)

        # 与 marshall_to 对称, 保证往返之后取值不变
        self._stip_deadline = state.timer.stip_deadline
        self._mtip_deadline = state.timer.mtip_deadline

        self._total_instrs = state.total_instrs

        self.fpr_bits[:] = state.fp.fprs[:]
        self.csrs["fcsr"].val = state.fp.fcsr & 0xFF
        self.csrs["frm"].val = (state.fp.fcsr >> 5) & 0x7
        self.csrs["fflags"].val = state.fp.fcsr & 0x1F

        self._unmarshall_imsic(state)
        # state.exec.isa_exts 不写回: 扩展能力取自平台声明, 引擎只读,
        # 不产生新取值.

    def _marshall_h(self, state: HartState) -> None:
        """把 H 扩展状态写入 ``HartState``."""
        h = state.h
        h.is_virtual = int(self.is_virtual)
        h.hstatus = self._raw_h_csr("hstatus")
        h.hedeleg = self._raw_h_csr("hedeleg")
        h.hideleg = self._raw_h_csr("hideleg")
        h.hie = self._raw_h_csr("hie")
        h.hvip = self._raw_h_csr("hvip")
        h.hgeie = self._raw_h_csr("hgeie")
        h.mtval2 = self._raw_h_csr("mtval2")
        h.hgeip = self._guest_pending_mask()
        h.htval = self._raw_h_csr("htval")
        h.htinst = self._raw_h_csr("htinst")
        h.mtinst = self._raw_h_csr("mtinst")
        h.hgatp = self._raw_h_csr("hgatp")
        h.hcounteren = self._raw_h_csr("hcounteren")
        h.htimedelta = self._raw_h_csr("htimedelta")
        h.vsstatus = self._raw_h_csr("vsstatus")
        h.vsie = self._raw_h_csr("vsie")
        h.vsatp = self._raw_h_csr("vsatp")
        h.vstvec = self._raw_h_csr("vstvec")
        h.vsscratch = self._raw_h_csr("vsscratch")
        h.vsepc = self._raw_h_csr("vsepc")
        h.vscause = self._raw_h_csr("vscause")
        h.vstval = self._raw_h_csr("vstval")
        h.vstimecmp = self._raw_h_csr("vstimecmp")

    def _unmarshall_h(self, state: HartState) -> None:
        """把 H 扩展状态写回本 hart; vsatp 与 hgatp 改变时刷新 TLB."""
        h = state.h
        self.is_virtual = h.is_virtual != 0
        if h.vsatp != self._raw_h_csr("vsatp"):
            self.vsatp_val = h.vsatp
        if h.hgatp != self._raw_h_csr("hgatp"):
            self.hgatp_val = h.hgatp
        for name, value in (
            ("hstatus", h.hstatus),
            ("hedeleg", h.hedeleg),
            ("hideleg", h.hideleg),
            ("hie", h.hie),
            ("hvip", h.hvip),
            ("hgeie", h.hgeie),
            ("htval", h.htval),
            ("htinst", h.htinst),
            ("mtinst", h.mtinst),
            ("mtval2", h.mtval2),
            ("hcounteren", h.hcounteren),
            ("htimedelta", h.htimedelta),
            ("vsstatus", h.vsstatus),
            ("vsie", h.vsie),
            ("vstvec", h.vstvec),
            ("vsscratch", h.vsscratch),
            ("vsepc", h.vsepc),
            ("vscause", h.vscause),
            ("vstval", h.vstval),
            ("vstimecmp", h.vstimecmp),
        ):
            if name in self.csrs:
                self.csrs[name].val = value

    def _raw_h_csr(self, name: str) -> int:
        """读取 H 扩展 CSR 的存储值; 未登记的 CSR 取 0."""
        return self.csrs[name].val if name in self.csrs else 0

    def marshall_isa_exts(self, state: HartState) -> None:
        """把本 hart 的扩展能力写入 ``HartState`` 的 ``IsaExtBits``.

        扩展能力是平台的静态属性, 只在状态数组分配时写入一次; 逐轮编组不重复
        写入.
        """
        words, length = encode_isa_ext_bits(self.ratified_hart_attrs.isa_exts)
        for index, word in enumerate(words):
            state.exec.isa_exts.words[index] = word
        state.exec.isa_exts.len = length
