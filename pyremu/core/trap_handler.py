#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""trap 投递与中断检查的操作类.

TrapOps 由 HartWithRegs 组合, 方法以 hart 自身为接收者.

Public methods:
    deliver_trap             : trap delivery with medeleg/mideleg delegation
    trap_ecall               : ECALL instruction trap
    trap_ebreak              : EBREAK instruction trap
    trap_mret                : MRET return from M-mode trap
    trap_sret                : SRET return from S-mode trap
    handle_wfi               : WFI wait-for-interrupt with TW check
    check_pending_interrupts : instruction-boundary interrupt polling
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyremu.configs_gen import PYREMU_HAS_SEMIHOSTING
from pyremu.core.priv_defs import (
    HSTATUS_GVA,
    HSTATUS_SPV,
    HSTATUS_SPVP,
    HSTATUS_VTSR,
    HSTATUS_VTW,
    MSTATUS_FS,
    MSTATUS_GVA,
    MSTATUS_MIE,
    MSTATUS_MPIE,
    MSTATUS_MPP,
    MSTATUS_MPRV,
    MSTATUS_MPV,
    MSTATUS_MXR,
    MSTATUS_SD,
    MSTATUS_SIE,
    MSTATUS_SPIE,
    MSTATUS_SPP,
    MSTATUS_SUM,
    MSTATUS_SXL_64,
    MSTATUS_TSR,
    MSTATUS_TW,
    MSTATUS_UBE,
    MSTATUS_UXL,
    MSTATUS_UXL_64,
    MSTATUS_VS,
    MSTATUS_XS,
    RiscvMode,
    VSIP_TO_HVIP_SHIFT,
    VSIP_VALID_MASK,
)
from pyremu.core.trap_def import (
    SEMIHOSTING_ERR,
    SEMIHOSTING_POST,
    SEMIHOSTING_PRE,
    SEMIHOSTING_SYS_EXIT,
    SEMIHOSTING_SYS_ISTTY,
    SEMIHOSTING_SYS_OPEN,
    SEMIHOSTING_SYS_WRITE,
    SEMIHOSTING_SYS_WRITEC,
    semihosting_write_stderr,
    trap_cause_code,
    TrapInfo,
    TrapType,
)
from pyremu.utils.mask import mask64

if TYPE_CHECKING:
    pass


# sstatus 是 mstatus 的受限视图.
# sstatus 的读写必须通过 mstatus 的对应位, 两者不可独立.
# MPRV 不在 sstatus 中; UXL 与 SD 为只读派生位.
SSTATUS_MASK = (
    MSTATUS_SIE
    | MSTATUS_SPIE
    | MSTATUS_UBE
    | MSTATUS_SPP
    | MSTATUS_VS
    | MSTATUS_FS
    | MSTATUS_XS
    | MSTATUS_SUM
    | MSTATUS_MXR
    | MSTATUS_UXL
    | MSTATUS_SD
)
# 可写 sstatus 的掩码排除只读的 VS、UXL 与 SD
SSTATUS_WRITABLE_MASK = SSTATUS_MASK & ~(MSTATUS_VS | MSTATUS_UXL | MSTATUS_SD)


def derive_sd(mstatus: int) -> int:
    """按 FS、VS、XS 三个字段是否为 3 算出 SD 位."""
    is_dirty = (mstatus & MSTATUS_FS) == MSTATUS_FS
    is_dirty |= (mstatus & MSTATUS_VS) == MSTATUS_VS
    is_dirty |= (mstatus & MSTATUS_XS) == MSTATUS_XS
    return MSTATUS_SD if is_dirty else 0


def mstatus_view(mstatus: int) -> int:
    """mstatus 的读出值: SD 由 FS、VS、XS 算出, UXL/SXL 在 RV64 上恒为 2."""
    return (
        (mstatus & ~MSTATUS_SD)
        | MSTATUS_UXL_64
        | MSTATUS_SXL_64
        | derive_sd(mstatus)
    )


# SPP / MPP 编码到 RiscvMode 的映射
_SPP_TO_MODE = {0: RiscvMode.U, 1: RiscvMode.S}
_MPP_TO_MODE = {0: RiscvMode.U, 1: RiscvMode.S, 2: RiscvMode.H, 3: RiscvMode.M}
_MODE_TO_MPP = {RiscvMode.U: 0, RiscvMode.S: 1, RiscvMode.H: 2, RiscvMode.M: 3}
_MODE_TO_SPP = {RiscvMode.U: 0, RiscvMode.S: 1}
# 故障 tval 为 guest virtual address 的异常 cause.
_GVA_TRAP_CAUSES = frozenset({0, 1, 4, 5, 6, 7, 12, 13, 15, 20, 21, 23})


class TrapOps:
    """trap 投递、特权指令、WFI 与中断检查的操作类."""

    def deliver_trap(
        self,
        cause: TrapType,
        tval: int = 0,
        info: TrapInfo = TrapInfo(),
    ) -> None:
        """统一的 trap 入口: 支持 M/S/HS/VS 四级投递.

        委派规则 (RISC-V Privileged Spec §3.1.9 与 H 扩展):
        - M 模式下发生的 trap 永不委派
        - 委派仅在 medeleg/mideleg 对应位为 1 时生效
        - 处于虚拟模式且 hedeleg/hideleg 对应位置位时投递到 VS 模式,
          否则投递到 HS 模式

        Args:
            cause: trap 类型 (TrapType 枚举).
            tval: 关联的故障地址或附加信息.
            info: is_interrupt 表示中断; guest_gpa 为 guest-page fault 的
                guest physical address; tinst 为写入 htinst/mtinst 的指令值;
                is_gva 表示本次故障的 tval 是否为 guest virtual address.
        """
        # trap 发生时清除 LR/SC 预留
        self.clear_reservation()

        # 记录是否从 WFI 唤醒 (用于排除中断 handler 的指令计数)
        was_wfi = self._waiting

        # 任何 trap 都会唤醒 WFI 等待中的 hart
        self._waiting = False
        if was_wfi:
            self._wfi_woken = True

        self._deliver_trap_routed(cause, tval, info)

    def _deliver_trap_routed(
        self,
        cause: TrapType,
        tval: int,
        info: TrapInfo,
    ) -> None:
        """按委派位与当前虚拟状态选择目标模式并投递."""
        code = trap_cause_code(cause)
        exc_code = code & 0x7FFF_FFFF_FFFF_FFFF  # 去掉 bit 63

        # M 模式下永不委派; S/U 模式下根据 medeleg/mideleg 判断
        delegate = False
        if self.mode != RiscvMode.M:
            choice = (
                self.csrs["mideleg"].val
                if info.is_interrupt
                else self.csrs["medeleg"].val
            )
            delegate = bool(choice & (1 << exc_code))
            if info.is_interrupt and exc_code in (2, 6, 10, 12):
                delegate = True

        if not delegate:
            self._trap_deliver_mmode(code, tval, info)
            return

        hdeleg = (
            self.csrs["hideleg"].val
            if info.is_interrupt
            else self.csrs["hedeleg"].val
        )
        if self.is_virtual and bool(hdeleg & (1 << exc_code)):
            self._trap_deliver_vs_mode(code, tval, info)
            return
        self._trap_deliver_smode(code, tval, info)

    def _sstatus_on_trap(self, status: int) -> int:
        """按进入 trap 的规则更新当前特权的 S 状态寄存器."""
        if status & MSTATUS_SIE:
            status |= MSTATUS_SPIE
        else:
            status &= ~MSTATUS_SPIE
        status &= ~MSTATUS_SIE
        spp = 1 if self.mode in (RiscvMode.S, RiscvMode.H) else 0
        status = (status & ~MSTATUS_SPP) | (spp << 8)
        return (status & ~MSTATUS_SD) | derive_sd(status)

    @staticmethod
    def _tvec_target(
        tvec: int,
        exc_code: int,
        is_interrupt: bool,
    ) -> int:
        """按 direct/vectored 模式计算 trap 向量的跳转地址."""
        mode = tvec & 0x3
        base = tvec & ~0x3
        if mode == 0 or not is_interrupt:
            return base
        return base + 4 * exc_code

    def _trap_deliver_vs_mode(
        self,
        code: int,
        tval: int,
        info: TrapInfo,
    ) -> None:
        """将 trap 投递到 VS 模式: 保存上下文到 VS 模式 CSR 并跳转 vstvec."""
        exc_code = code & 0x7FFF_FFFF_FFFF_FFFF
        is_interrupt = info.is_interrupt
        if is_interrupt and exc_code in (2, 6, 10):
            exc_code -= 1
            code = (1 << 63) | exc_code
        self._csr_write_raw("vsepc", self.pc)
        self._csr_write_raw("vscause", code)
        self._csr_write_raw("vstval", tval)
        self._csr_write_raw(
            "htval",
            mask64((info.guest_gpa or 0) >> 2),
        )
        self._csr_write_raw("htinst", mask64(info.tinst))

        hstatus = self._csr_read_raw("hstatus") & ~HSTATUS_GVA
        self._csr_write_raw("hstatus", hstatus)

        vsstatus = self._csr_read_raw("vsstatus")
        self._csr_write_raw("vsstatus", self._sstatus_on_trap(vsstatus))

        self.mode = RiscvMode.S
        self.is_virtual = True
        self.pc = self._tvec_target(
            self._csr_read_raw("vstvec"),
            exc_code,
            is_interrupt,
        )

    def _trap_deliver_smode(
        self,
        code: int,
        tval: int,
        info: TrapInfo,
    ) -> None:
        """将 trap 投递到 S/HS 模式: 保存上下文并跳转 stvec."""
        exc_code = code & 0x7FFF_FFFF_FFFF_FFFF
        prev_mode = self.mode
        prev_virt = self.is_virtual
        self.sepc_val = self.pc
        self.scause_val = code
        self.stval_val = tval

        hstatus = self._csr_read_raw("hstatus")
        if prev_virt:
            if prev_mode in (RiscvMode.S, RiscvMode.H):
                hstatus |= HSTATUS_SPVP
            else:
                hstatus &= ~HSTATUS_SPVP
            hstatus |= HSTATUS_SPV
            self.is_virtual = False
        else:
            hstatus &= ~HSTATUS_SPV
        is_gva_field = info.is_gva or (
            prev_virt and exc_code in _GVA_TRAP_CAUSES
        )
        if is_gva_field:
            hstatus |= HSTATUS_GVA
        else:
            hstatus &= ~HSTATUS_GVA
        self._csr_write_raw("hstatus", hstatus)
        self._csr_write_raw(
            "htval",
            mask64((info.guest_gpa or 0) >> 2),
        )
        self._csr_write_raw("htinst", mask64(info.tinst))

        self.mstatus_val = self._sstatus_on_trap(self.mstatus_val)
        self.mode = RiscvMode.S
        self.pc = self._tvec_target(
            self._csr_read_raw("stvec"),
            exc_code,
            info.is_interrupt,
        )

    def _trap_deliver_mmode(
        self,
        code: int,
        tval: int,
        info: TrapInfo,
    ) -> None:
        """将 trap 投递到 M 模式: 保存上下文到 M 模式 CSR 并跳转 mtvec."""
        prev_mode = self.mode
        prev_virt = self.is_virtual
        self.mepc_val = self.pc
        self.mcause_val = code
        self.mtval_val = tval

        mstatus = self.mstatus_val
        if mstatus & MSTATUS_MIE:
            mstatus |= MSTATUS_MPIE
        else:
            mstatus &= ~MSTATUS_MPIE
        mstatus &= ~MSTATUS_MIE

        mpp_code = _MODE_TO_MPP.get(prev_mode, 0)
        mstatus = (mstatus & ~MSTATUS_MPP) | (mpp_code << 11)
        mstatus &= ~(MSTATUS_MPV | MSTATUS_GVA)
        if prev_virt:
            mstatus |= MSTATUS_MPV
            if tval or info.is_gva:
                mstatus |= MSTATUS_GVA
        elif info.is_gva:
            mstatus |= MSTATUS_GVA
        self.mstatus_val = mstatus

        self._csr_write_raw(
            "mtval2",
            mask64((info.guest_gpa or 0) >> 2),
        )
        self._csr_write_raw("mtinst", mask64(info.tinst))
        self.mode = RiscvMode.M
        self.is_virtual = False
        self.pc = self._tvec_target(
            self._csr_read_raw("mtvec"),
            code & 0x7FFF_FFFF_FFFF_FFFF,
            info.is_interrupt,
        )

    #  ECALL / EBREAK / MRET / SRET

    def trap_ill_instr(self, tval: int) -> None:
        """非法指令陷态: 携带该指令的编码作为 *tval*."""
        self.deliver_trap(TrapType.IllInstr, tval=tval)

    def trap_ecall(
        self,
    ) -> None:
        """ECALL: 根据当前特权级触发相应的环境调用 trap."""
        if self.mode == RiscvMode.S and self.is_virtual:
            cause = TrapType.EcallFromHmode
        else:
            _ecall_map: dict[RiscvMode, TrapType] = {
                RiscvMode.U: TrapType.EcallFromUmode,
                RiscvMode.S: TrapType.EcallFromSmode,
                RiscvMode.M: TrapType.EcallFromMmode,
            }
            cause = _ecall_map.get(self.mode, TrapType.IllInstr)
        self.deliver_trap(cause, tval=self.pc)

    def _sh_read_ram(
        self,
        pa: int,
        size: int,
    ) -> bytes:
        """读物理 RAM *size* 字节; 越界返回全零, 与加速执行引擎的
        read_ram_u64/u8 一致.

        加速执行引擎仅在 ``[ram_base, ram_base + ram_size)`` 内读, 越界视为 0;
        设备 MMIO 地址不在此范围内, 一并视为越界. 落在 PIE 链接地址区间内的
        地址按同一段字节读取.
        """
        bus = self._bus
        if (
            bus is None
            or size < 1
            or not bus.is_ram_addr(pa)
            or not bus.is_ram_addr(pa + size - 1)
        ):
            return b"\x00" * size
        return bus.read_ram_direct(pa, size)

    def _semihosting_markers_match(
        self,
    ) -> bool:
        """检测 hart.pc 处的 ebreak 是否处于 semihosting marker 序列中.

        identity (VA=PA) 映射下 pc 即物理地址, 直接经 Bus 读取固件字节.
        """
        bus = self._bus
        if bus is None:
            return False
        data = bus.try_read(self.pc - 4, 12)
        if data is None or len(data) < 12:
            return False
        return (
            int.from_bytes(data[0:4], "little") == SEMIHOSTING_PRE
            and int.from_bytes(data[8:12], "little") == SEMIHOSTING_POST
        )

    def _semihosting_service(
        self,
    ) -> None:
        """服务带 marker 的 ebreak, 与加速执行引擎的 try_semihosting 语义一致.

        按 a0 操作码分发, 结果写回 a0, 并将 pc 前进 8 越过 ebreak 与退出 marker,
        使序列余下的 ``sext.w/bltz`` 等指令自然处理返回值. SYS_EXIT 除外: 置停机
        标记供 run() 返回, 与纯 Python 引擎原有的处理相同, 不投递断点 trap.
        """
        op = self.gprs[10]
        param = self.gprs[11]
        if op == SEMIHOSTING_SYS_EXIT:
            self._semihosting_sys_exit = True
            return
        if op == SEMIHOSTING_SYS_WRITEC:
            # 参数块指向单个字符
            ch = self._sh_read_ram(param, 1)[0]
            semihosting_write_stderr(bytes([ch]))
            self.gprs[10] = 0
        elif op == SEMIHOSTING_SYS_WRITE:
            # 参数块: fd / buf 物理地址 / 长度
            fd = int.from_bytes(self._sh_read_ram(param, 8), "little")
            buf_addr = int.from_bytes(self._sh_read_ram(param + 8, 8), "little")
            length = int.from_bytes(self._sh_read_ram(param + 16, 8), "little")
            bus = self._bus
            if length == 0:
                self.gprs[10] = 0
            elif fd not in (1, 2):
                self.gprs[10] = SEMIHOSTING_ERR
            elif (
                bus is None
                or not bus.is_ram_addr(buf_addr)
                or not bus.is_ram_addr(buf_addr + length - 1)
            ):
                self.gprs[10] = SEMIHOSTING_ERR
            else:
                semihosting_write_stderr(self._sh_read_ram(buf_addr, length))
                self.gprs[10] = 0
        elif op == SEMIHOSTING_SYS_OPEN:
            # 返回合法的 fd, 使固件探测时认为存在宿主, 与加速执行引擎一致
            self.gprs[10] = 1
        elif op == SEMIHOSTING_SYS_ISTTY:
            fd = int.from_bytes(self._sh_read_ram(param, 8), "little")
            self.gprs[10] = int(fd <= 2)
        else:
            self.gprs[10] = SEMIHOSTING_ERR
        self.pc = mask64(self.pc + 8)

    def trap_ebreak(
        self,
    ) -> None:
        """EBREAK: 断点异常."""
        # semihosting marker 序列不投递断点 trap, 由 _semihosting_service
        # 内联服务, SYS_EXIT 置停机标记供 run() 返回. 加速执行引擎的处理与此
        # 一致, 详见上方注释. PYREMU_HAS_SEMIHOSTING=0 时该序列按普通 ebreak
        # 投递断点 trap, 固件的探测因此判定宿主不支持, 控制台回落到 UART.
        if PYREMU_HAS_SEMIHOSTING and self._semihosting_markers_match():
            self._semihosting_service()
            return
        self.deliver_trap(TrapType.Breakpoint, tval=self.pc)

    def trap_mret(
        self,
    ) -> None:
        """MRET: 从 M 模式 trap 返回.

        恢复进入 M 模式 trap 前保存的特权级、中断使能与虚拟化模式.
        仅在 M 模式下合法; 否则触发 IllInstr.
        """
        if self.mode != RiscvMode.M:
            self.deliver_trap(TrapType.IllInstr, tval=0x30200073)
            return
        mstatus = self.mstatus_val

        # 恢复特权级与虚拟化模式
        mpp = (mstatus & MSTATUS_MPP) >> 11
        prev_mode = _MPP_TO_MODE.get(mpp, RiscvMode.U)
        prev_virt = bool(mstatus & MSTATUS_MPV) and prev_mode != RiscvMode.M
        self.mode = prev_mode
        self.is_virtual = prev_virt

        # 返回特权级低于 M 时清除 MPRV (RISC-V 特权规范 §3.3.2)
        if prev_mode != RiscvMode.M:
            mstatus &= ~MSTATUS_MPRV

        # 恢复中断使能: MIE <- MPIE, 然后 MPIE <- 1
        if mstatus & MSTATUS_MPIE:
            mstatus |= MSTATUS_MIE
        else:
            mstatus &= ~MSTATUS_MIE
        mstatus |= MSTATUS_MPIE

        # MPP 设置为 U 模式, 清除 MPV
        mstatus &= ~(MSTATUS_MPP | MSTATUS_MPV)
        self.mstatus_val = mstatus
        self.pc = mask64(self.mepc_val)

    @staticmethod
    def _sstatus_on_sret(status: int) -> int:
        """SRET 对当前特权 S 状态寄存器的更新."""
        if status & MSTATUS_SPIE:
            status |= MSTATUS_SIE
        else:
            status &= ~MSTATUS_SIE
        status |= MSTATUS_SPIE
        status &= ~(MSTATUS_SPP | MSTATUS_MPRV)
        return (status & ~MSTATUS_SD) | derive_sd(status)

    def trap_sret(
        self,
    ) -> None:
        """SRET: 从 S 模式 trap 返回.

        V=0 时按 hstatus.SPV 决定返回后是否进入虚拟模式, 返回特权级取自
        SPP; V=1 时使用 VS 状态与 vsepc, 保持虚拟模式.
        mstatus.TSR=1 时 S 模式执行触发 IllInstr, M 模式不受该位约束;
        V=1 且 hstatus.VTSR=1 时触发 VirtualInstruction.
        """
        if self.mode in (RiscvMode.U, RiscvMode.D):
            self.deliver_trap(TrapType.IllInstr, tval=0x10200073)
            return
        if (
            self.mode
            in (
                RiscvMode.S,
                RiscvMode.H,
            )
            and self.mstatus_val & MSTATUS_TSR
        ):
            self.deliver_trap(TrapType.IllInstr, tval=0x10200073)
            return
        if (
            self.is_virtual
            and self.mode == RiscvMode.S
            and self._csr_read_raw("hstatus") & HSTATUS_VTSR
        ):
            self.deliver_trap(
                TrapType.VirtualInstruction,
                tval=0x10200073,
            )
            return

        if self.is_virtual:
            vsstatus = self._csr_read_raw("vsstatus")
            self._csr_write_raw("vsstatus", self._sstatus_on_sret(vsstatus))
            self.mode = RiscvMode.S if vsstatus & MSTATUS_SPP else RiscvMode.U
            self.pc = mask64(self._csr_read_raw("vsepc"))
            return

        hstatus = self._csr_read_raw("hstatus")
        prev_virt = bool(hstatus & HSTATUS_SPV)
        if prev_virt:
            self._csr_write_raw("hstatus", hstatus & ~HSTATUS_SPV)
        mstatus = self.mstatus_val
        prev_mode = RiscvMode.S if mstatus & MSTATUS_SPP else RiscvMode.U
        self.mstatus_val = self._sstatus_on_sret(mstatus)
        self.mode = prev_mode
        self.is_virtual = prev_virt
        self.pc = mask64(self.sepc_val)

        # 不在此处清除 _wfi_woken (同 trap_mret 的注释说明).

    #  WFI (Wait For Interrupt): 低功耗等待

    def handle_wfi(
        self,
        instr: int,
    ) -> None:
        """WFI 指令: 若已有待处理的使能中断则立即返回 (NOP);
        否则 hart 进入等待状态, 由中断唤醒.

        RISC-V Privileged Spec §3.3.5 与 H 扩展:
        - 非 M 模式且 mstatus.TW=1 时触发 IllInstr
        - 非虚拟 U 模式触发 IllInstr
        - 虚拟模式 U 或 (S 且 hstatus.VTW=1) 触发 VirtualInstruction
        - 若中断已挂起且使能, WFI 不等待
        - 等待期间不检查全局中断使能, 仅 mip & mie 非零即可唤醒
        """
        if self.mode in (RiscvMode.S, RiscvMode.H) and (
            self.mstatus_val & MSTATUS_TW
        ):
            self.deliver_trap(TrapType.IllInstr, tval=instr)
            return
        if self.mode == RiscvMode.U and not self.is_virtual:
            self.deliver_trap(TrapType.IllInstr, tval=instr)
            return
        if self.is_virtual and (
            self.mode == RiscvMode.U
            or (
                self.mode == RiscvMode.S
                and self._csr_read_raw("hstatus") & HSTATUS_VTW
            )
        ):
            self.deliver_trap(
                TrapType.VirtualInstruction,
                tval=instr,
            )
            return

        # 上次等待被中断唤醒后再次执行 WFI: 视为 NOP, 推进 PC 以允许
        # while (state != READY) wfi() 轮询循环重新检查状态条件.
        if self._wfi_woken:
            self._wfi_woken = False
            return

        # 检查是否已有待处理且使能的中断
        pending = self.mip_val
        wake_mask = self.mie_val | self._csr_read_raw("hie")
        if self.is_virtual:
            pending |= self._virtual_pending_bits()
            vsie = self._csr_read_raw("vsie") & VSIP_VALID_MASK
            wake_mask |= vsie << VSIP_TO_HVIP_SHIFT
        if pending & wake_mask:
            return

        # 无可处理中断则进入等待状态, 重置唤醒标记
        self._waiting = True
        self._wfi_woken = False

    def deliver_trap_nested_enabled(
        self,
        cause: TrapType,
        tval: int = 0,
        info: TrapInfo = TrapInfo(),
    ) -> None:
        """deliver_trap 的嵌套中断变体.

        与 deliver_trap 相同, 但用于嵌套中断投递场景 (中断 handler 内再次触发
        中断).
        """
        self.clear_reservation()
        was_wfi = self._waiting
        self._waiting = False
        if was_wfi:
            self._wfi_woken = True
        self._deliver_trap_routed(cause, tval, info)

    @property
    def mstatus_val(self) -> int:
        """读取完整 mstatus CSR 值."""
        return self.csrs["mstatus"].val

    @mstatus_val.setter
    def mstatus_val(self, v: int):
        self.csrs["mstatus"].val = v

    @property
    def mie(self) -> bool:
        return bool(self.mstatus_val & MSTATUS_MIE)

    @mie.setter
    def mie(self, en: bool):
        """设置 Machine 中断使能."""
        if en:
            self.mstatus_val |= MSTATUS_MIE
        else:
            self.mstatus_val &= ~MSTATUS_MIE

    @property
    def mpie(self) -> bool:
        return bool(self.mstatus_val & MSTATUS_MPIE)

    @mpie.setter
    def mpie(self, en: bool):
        if en:
            self.mstatus_val |= MSTATUS_MPIE
        else:
            self.mstatus_val &= ~MSTATUS_MPIE

    @property
    def mpp(self) -> RiscvMode:
        """从 mstatus.MPP 字段解码先前的特权级."""
        raw = (self.mstatus_val & MSTATUS_MPP) >> 11
        return _MPP_TO_MODE.get(raw, RiscvMode.U)

    @mpp.setter
    def mpp(self, mode: RiscvMode):
        """将当前特权级编码写入 mstatus.MPP."""
        raw = _MODE_TO_MPP.get(mode, 0)
        self.mstatus_val = (self.mstatus_val & ~MSTATUS_MPP) | (raw << 11)

    @property
    def sie(self) -> bool:
        return bool(self.mstatus_val & MSTATUS_SIE)

    @sie.setter
    def sie(self, en: bool):
        if en:
            self.mstatus_val |= MSTATUS_SIE
        else:
            self.mstatus_val &= ~MSTATUS_SIE

    @property
    def spie(self) -> bool:
        return bool(self.mstatus_val & MSTATUS_SPIE)

    @spie.setter
    def spie(self, en: bool):
        if en:
            self.mstatus_val |= MSTATUS_SPIE
        else:
            self.mstatus_val &= ~MSTATUS_SPIE

    @property
    def spp(self) -> RiscvMode:
        """从 mstatus.SPP 字段解码 Supervisor 先前的特权级."""
        raw = (self.mstatus_val & MSTATUS_SPP) >> 8
        return _SPP_TO_MODE.get(raw, RiscvMode.U)

    @spp.setter
    def spp(self, mode: RiscvMode):
        raw = _MODE_TO_SPP.get(mode, 0)
        self.mstatus_val = (self.mstatus_val & ~MSTATUS_SPP) | (raw << 8)

    @property
    def mtvec_val(self) -> int:
        """M 模式 trap 向量基址 (低 2 位为 MODE)."""
        return self.csrs["mtvec"].val

    @property
    def stvec_val(self) -> int:
        """S 模式 trap 向量基址."""
        return self.csrs["stvec"].val

    @property
    def mepc_val(self) -> int:
        return self.csrs["mepc"].val

    @mepc_val.setter
    def mepc_val(self, v: int):
        self.csrs["mepc"].val = v

    @property
    def sepc_val(self) -> int:
        return self.csrs["sepc"].val

    @sepc_val.setter
    def sepc_val(self, v: int):
        self.csrs["sepc"].val = v

    @property
    def mcause_val(self) -> int:
        return self.csrs["mcause"].val

    @mcause_val.setter
    def mcause_val(self, v: int):
        self.csrs["mcause"].val = v

    @property
    def scause_val(self) -> int:
        return self.csrs["scause"].val

    @scause_val.setter
    def scause_val(self, v: int):
        self.csrs["scause"].val = v

    @property
    def mtval_val(self) -> int:
        return self.csrs["mtval"].val

    @mtval_val.setter
    def mtval_val(self, v: int):
        self.csrs["mtval"].val = v

    @property
    def stval_val(self) -> int:
        return self.csrs["stval"].val

    @stval_val.setter
    def stval_val(self, v: int):
        self.csrs["stval"].val = v
