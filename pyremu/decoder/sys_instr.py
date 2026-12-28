# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026
"""特权指令与 CSR 指令.

SysInstrOps 由 decoder/hart.py 的 Hart 组合, 方法以 hart 自身为接收者.
funct3 为 0 时按 funct12 分发 ECALL / EBREAK / MRET / SRET / SFENCE.VMA 等特权
指令, 其余 funct3 按 CSR 指令的种类读写 CSR 寄存器.
"""

from pyremu.basic_types import IntPair
from pyremu.core.hart import HartGroup
from pyremu.core.priv_defs import (
    HSTATUS_HU,
    HSTATUS_VTVM,
    MSTATUS_TVM,
    RiscvMode,
)
from pyremu.core.trap_def import TrapInfo, TrapType
from pyremu.utils.mask import mask64, sext

HlvLoadSpec = tuple[int, bool, bool]
_HLV_LOADS: dict[IntPair, HlvLoadSpec] = {
    (0x30, 0): (1, True, False),  # HLV.B
    (0x30, 1): (1, False, False),  # HLV.BU
    (0x32, 0): (2, True, False),  # HLV.H
    (0x32, 1): (2, False, False),  # HLV.HU
    (0x32, 3): (2, False, True),  # HLVX.HU
    (0x34, 0): (4, True, False),  # HLV.W
    (0x34, 1): (4, False, False),  # HLV.WU
    (0x34, 3): (4, False, True),  # HLVX.WU
    (0x36, 0): (8, True, False),  # HLV.D
}
_HSV_STORES: dict[int, int] = {
    0x31: 1,  # HSV.B
    0x33: 2,  # HSV.H
    0x35: 4,  # HSV.W
    0x37: 8,  # HSV.D
}

CSR_OPS = {
    0b001: (lambda old, src: src, False),  # CSRRW
    0b010: (lambda old, src: old | src, True),  # CSRRS
    0b011: (lambda old, src: old & ~src, True),  # CSRRC
    0b101: (lambda old, src: src, False),  # CSRRWI
    0b110: (lambda old, src: old | src, True),  # CSRRSI
    0b111: (lambda old, src: old & ~src, True),  # CSRRCI
}


class SysInstrOps:
    """特权指令与 CSR 指令的处理方法."""

    def _flush_tlbs(self, vpn: int | None, all_harts: HartGroup | None) -> None:
        """SFENCE.VMA 的刷新, 广播到全部 hart.

        本 hart 也参与刷新; vpn 为 None 时刷新全部条目, 否则为 VA>>12 的页号;
        all_harts 为全部 hart 的弱引用视图, 由调用方传入以避免每 hart 持有重复
        引用. 本次刷新另计入 TLB 刷新计数, 使加速执行引擎内既有的条目作废.
        """
        self.note_tlb_flush()
        if vpn is None:
            self.itlb.flush_all()
            self.dtlb.flush_all()
            for h in all_harts or []:
                if h is self:
                    continue
                h.itlb.flush_all()
                h.dtlb.flush_all()
            return
        self.itlb.flush(vpn)
        self.dtlb.flush(vpn)
        for h in all_harts or []:
            if h is self:
                continue
            h.itlb.flush(vpn)
            h.dtlb.flush(vpn)

    def _sys_ecall(self, instr: int) -> None:
        self.trap_ecall()

    def _sys_ebreak(self, instr: int) -> None:
        self.trap_ebreak()

    def _sys_mret(self, instr: int) -> None:
        self.trap_mret()

    def _sys_sret(self, instr: int) -> None:
        self.trap_sret()

    def _sys_wfi(self, instr: int) -> None:
        self.handle_wfi(instr)

    def _sys_sfence_vma(self, instr: int) -> None:
        """SFENCE.VMA: rs1=x0 时刷新全部 TLB, 否则仅刷新该虚地址对应的条目.

        刷新同步到全部 hart. V=1 时 U 模式或 hstatus.VTVM=1 触发
        VirtualInstruction; V=0 时 U 模式或 S 模式且 mstatus.TVM=1 触发
        IllInstr.
        """
        if self.is_virtual:
            if self.mode == RiscvMode.U or (
                self._csr_read_raw("hstatus") & HSTATUS_VTVM
            ):
                self.deliver_trap(
                    TrapType.VirtualInstruction,
                    tval=instr,
                    info=TrapInfo(),
                )
                return
        elif self.mode == RiscvMode.U or (
            self.mode in (RiscvMode.S, RiscvMode.H)
            and self.mstatus_val & MSTATUS_TVM
        ):
            self.deliver_trap(TrapType.IllInstr, tval=instr, info=TrapInfo())
            return
        rs1 = self._f.rs1
        vpn = None if rs1 == 0 else self.gprs[rs1] >> 12
        self._flush_tlbs(vpn, self._all_harts)

    def _sys_hfence_vvma(self, instr: int) -> None:
        """HFENCE.VVMA: V=1 触发 VirtualInstruction, M/HS 模式刷新 TLB."""
        if self.is_virtual:
            self.deliver_trap(
                TrapType.VirtualInstruction,
                tval=instr,
                info=TrapInfo(),
            )
            return
        if self.mode not in (RiscvMode.M, RiscvMode.S, RiscvMode.H):
            self.deliver_trap(TrapType.IllInstr, tval=instr, info=TrapInfo())
            return
        self._flush_tlbs(None, self._all_harts)

    def _sys_hfence_gvma(self, instr: int) -> None:
        """HFENCE.GVMA: HS 模式且 mstatus.TVM=1 触发 IllInstr, 其余同 VVMA."""
        if (
            not self.is_virtual
            and self.mode in (RiscvMode.S, RiscvMode.H)
            and self.mstatus_val & MSTATUS_TVM
        ):
            self.deliver_trap(TrapType.IllInstr, tval=instr, info=TrapInfo())
            return
        self._sys_hfence_vvma(instr)

    def _hlsv_privilege_ok(self, instr: int) -> bool:
        """HLV/HSV 的特权检查; 不合法时投递陷态并返回 False."""
        if self.mode == RiscvMode.M:
            return True
        if self.is_virtual:
            self.deliver_trap(
                TrapType.VirtualInstruction,
                tval=instr,
                info=TrapInfo(),
            )
            return False
        if self.mode == RiscvMode.U and not (
            self._csr_read_raw("hstatus") & HSTATUS_HU
        ):
            self.deliver_trap(TrapType.IllInstr, tval=instr, info=TrapInfo())
            return False
        return True

    def _sys_hlv_hsv(self, f, instr: int) -> None:
        """执行 HLV、HLVX 与 HSV 指令."""
        if f.func7 in _HSV_STORES:
            if f.rd != 0:
                raise ValueError("HSV requires rd=0")
            if not self._hlsv_privilege_ok(instr):
                return
            size = _HSV_STORES[f.func7]
            addr = mask64(self.gprs[f.rs1])
            val = self.gprs[f.rs2]
            data = val.to_bytes(8, "little")[:size]
            self.hlsv_write(addr, data)
            return
        spec = _HLV_LOADS.get((f.func7, f.rs2))
        if spec is None:
            raise ValueError(
                f"invalid HLV encoding funct7={f.func7:#x} rs2={f.rs2}"
            )
        if not self._hlsv_privilege_ok(instr):
            return
        size, is_signed, is_execute = spec
        addr = mask64(self.gprs[f.rs1])
        saved_pc = self.pc
        data = self.hlsv_read(addr, size, is_execute=is_execute)
        if self.pc != saved_pc:
            return
        val = int.from_bytes(data, "little")
        if is_signed:
            val = sext(val, size * 8)
        if f.rd != 0:
            self.gprs[f.rd] = val

    def _sys_mfence_did(self, instr: int) -> None:
        mdid_val = self.mdid_val
        for h in self._all_harts or [self]:
            h.itlb.flush_by_mdid(mdid_val)
            h.dtlb.flush_by_mdid(mdid_val)
        self.note_tlb_flush()
        if self._bus is not None and self._bus.l2 is not None:
            self._bus.l2.flush_by_mdid(mdid_val)

    def _sys_privileged(self, f, instr: int) -> None:
        """执行 funct3=0 的特权指令, 由 funct12 决定具体操作."""
        funct12 = f.func12
        handler = {
            0x000: self._sys_ecall,
            0x001: self._sys_ebreak,
            0x302: self._sys_mret,
            0x102: self._sys_sret,
            0x105: self._sys_wfi,
            0x5A0: self._sys_mfence_did,
        }.get(funct12)
        if handler is None and 0x120 <= funct12 <= 0x13F:
            # SFENCE.VMA: funct7 0b0001001，
            # 其 rs2 编码在 funct12 的低 5 位
            handler = self._sys_sfence_vma
        funct7 = f.func7
        if handler is None and funct7 == 0x11:
            handler = self._sys_hfence_vvma
        if handler is None and funct7 == 0x31:
            handler = self._sys_hfence_gvma
        if handler is None:
            raise ValueError(f"unknown privileged funct12={funct12:#05x}")
        handler(instr)

    def _sys_csr(self, f, spec: tuple) -> None:
        """执行 CSR 指令; spec 给出新值算法与写入条件.

        CSRRS 与 CSRRC 只改写源操作数中置位的位, 故把源操作数作为写入掩码交给
        write_csr; CSRRW 改写全部位, 掩码取 None.
        """
        calc, is_conditional = spec
        csr_addr = f.func12
        is_imm = (f.func3 & 0b100) != 0
        src = f.rs1 if is_imm else self.gprs[f.rs1]
        is_write = (src != 0) if is_conditional else True
        self.validate_csr(csr_addr, is_write=is_write)
        old = self.read_csr(csr_addr)
        if f.rd != 0:
            self.gprs[f.rd] = old
        if is_write:
            write_mask = src if is_conditional else None
            self.write_csr(csr_addr, calc(old, src), write_mask=write_mask)

    def exec_sys(self, f, instr: int) -> int:
        """执行系统指令 (特权指令或 CSR 访问).

        Returns:
            0: pc 已被修改 (陷态或返回)
            4: pc 正常推进
        """
        saved_pc = self.pc
        if f.func3 == 0:
            self._sys_privileged(f, instr)
        elif f.func3 == 4:
            self._sys_hlv_hsv(f, instr)
        else:
            spec = CSR_OPS.get(f.func3)
            if spec is None:
                raise ValueError(f"invalid funct3={f.func3:#x} for sys")
            self._sys_csr(f, spec)
        return 0 if self.pc != saved_pc else 4
