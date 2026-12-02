#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""trap 投递与中断检查的操作类.

TrapOps 由 HartWithRegs 组合, 方法以 hart 自身为接收者.

Public methods:
    deliver_trap              — trap delivery with medeleg/mideleg delegation
    trap_ecall                — ECALL instruction trap
    trap_ebreak               — EBREAK instruction trap
    trap_mret                 — MRET return from M-mode trap
    trap_sret                 — SRET return from S-mode trap
    handle_wfi                — WFI wait-for-interrupt with TW check
    check_pending_interrupts  — instruction-boundary interrupt polling
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyremu.configs_gen import PYREMU_HAS_SEMIHOSTING
from pyremu.core.priv_defs import (
    MSTATUS_FS,
    MSTATUS_MIE,
    MSTATUS_MPIE,
    MSTATUS_MPP,
    MSTATUS_MPRV,
    MSTATUS_MXR,
    MSTATUS_SD,
    MSTATUS_SIE,
    MSTATUS_SPIE,
    MSTATUS_SPP,
    MSTATUS_SUM,
    MSTATUS_TSR,
    MSTATUS_TW,
    MSTATUS_UBE,
    MSTATUS_UXL,
    MSTATUS_UXL_64,
    MSTATUS_VS,
    MSTATUS_XS,
    RiscvMode,
)
from pyremu.core.trap_def import (
    HW_MIP_MASK,
    INT_PRIORITY,
    MODE_S_VALUE,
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
    TrapType,
)
from pyremu.interrupt.controller import INT_SOURCE_MIP_MASK, IntSource
from pyremu.utils.mask import mask16, mask32, mask64

if TYPE_CHECKING:
    from pyremu.interrupt.controller import InterruptController


# sstatus 是 mstatus 的受限视图 (RISC-V 特权规范 §4.1.1).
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
_SSTATUS_WRITABLE_MASK = SSTATUS_MASK & ~(MSTATUS_VS | MSTATUS_UXL | MSTATUS_SD)


def _derive_sd(mstatus: int) -> int:
    """按 FS、VS、XS 三个字段是否为 3 算出 SD 位."""
    is_dirty = (mstatus & MSTATUS_FS) == MSTATUS_FS
    is_dirty |= (mstatus & MSTATUS_VS) == MSTATUS_VS
    is_dirty |= (mstatus & MSTATUS_XS) == MSTATUS_XS
    return MSTATUS_SD if is_dirty else 0


def mstatus_view(mstatus: int) -> int:
    """mstatus 的读出值: SD 由 FS、VS、XS 算出, UXL 在 RV64 上恒为 2."""
    return (mstatus & ~MSTATUS_SD) | MSTATUS_UXL_64 | _derive_sd(mstatus)


# IMSIC 的实现不提供 mireg2 至 mireg6 与 sireg2 至 sireg6, 读回零.
_UNUSED_IMSIC_CSRS: frozenset[str] = frozenset(
    {
        "mireg2",
        "mireg3",
        "mireg4",
        "mireg5",
        "mireg6",
        "sireg2",
        "sireg3",
        "sireg4",
        "sireg5",
        "sireg6",
    }
)

# SPP / MPP 编码到 RiscvMode 的映射
_SPP_TO_MODE = {0: RiscvMode.U, 1: RiscvMode.S}
_MPP_TO_MODE = {0: RiscvMode.U, 1: RiscvMode.S, 2: RiscvMode.H, 3: RiscvMode.M}
_MODE_TO_MPP = {RiscvMode.U: 0, RiscvMode.S: 1, RiscvMode.H: 2, RiscvMode.M: 3}
_MODE_TO_SPP = {RiscvMode.U: 0, RiscvMode.S: 1}


class TrapOps:
    """trap 投递、特权指令、WFI 与中断检查的操作类."""

    def update_hw_mip(self, hw_mip_bits: int) -> None:
        """用当前硬件状态替换 mip CSR 中的硬件源位.

        与简单的 `current_mip | hw_mip_bits` 不同, 此函数**清除**已不再被
        硬件源断言的位, 防止中断源撤除后无限重投递 (如 CLINT MSIP 清零后
        mip.MSIP 仍残留导致 MmodeSoftInterrupt 风暴).
        """
        current = self._csr_read_raw("mip")
        merged = (current & ~HW_MIP_MASK) | hw_mip_bits
        # 硬件位未变化时省去一次 CSR 写入
        # 否则每条指令边界都会调用本函数.
        if merged != current:
            self._csr_write_raw("mip", merged)

    def _resolve_stip(
        self,
        mip_bits: int,
        ctrl: InterruptController,
    ) -> tuple[int, bool]:
        """按 sstc 定时器的状态合并 mip.STIP, 返回 (mip 位, 是否挂起).

        平台未声明 sstc 或 stimecmp 为 0 时, STIP 取软件写入的 mip.STIP, 定时器
        状态不得清除该位; 固件在这种情形下以 mtimecmp 承担 S 模式定时器. 否则
        STIP 由定时器决定: mtime 到达比较值即挂起, 未到达即不挂起.
        """
        sti_mask = INT_SOURCE_MIP_MASK[IntSource.STI]
        has_sstc = self.ratified_hart_attrs.has_ext("sstc")
        stimecmp_val = self._csr_read_raw("stimecmp") if has_sstc else 0
        if stimecmp_val == 0:
            is_pending = bool(self._csr_read_raw("mip") & sti_mask)
            return (
                (mip_bits | sti_mask) if is_pending else mip_bits
            ), is_pending
        if ctrl.get_mtime() >= stimecmp_val:
            return mip_bits | sti_mask, True
        return mip_bits, False

    #  Trap 处理

    def deliver_trap(
        self,
        cause: TrapType,
        tval: int = 0,
        is_interrupt: bool = False,
    ) -> None:
        """统一的 trap 入口 — 支持委派到 S 模式.

        根据 medeleg (异常委派) / mideleg (中断委派) 和当前特权级
        决定 trap 目标:
        - M 模式: 保存到 mepc/mcause/mtval, 跳转 mtvec
        - S 模式: 保存到 sepc/scause/stval, 跳转 stvec

        委派规则 (RISC-V Privileged Spec §3.1.9):
        - M 模式下发生的 trap 永不委派
        - 委派仅在 medeleg/mideleg 对应位为 1 时生效
        - 无需额外检查"不委派到更高特权级", S 是唯一委派目标且 < M

        Args:
            cause: trap 类型 (TrapType 枚举).
            tval: 关联的故障地址或附加信息.
            is_interrupt: 表示中断 (True) 还是异常 (False).
        """
        # trap 发生时清除 LR/SC 预留
        self.clear_reservation()

        # 记录是否从 WFI 唤醒 (用于排除中断 handler 的指令计数)
        was_wfi = self._waiting

        # 任何 trap 都会唤醒 WFI 等待中的 hart
        self._waiting = False
        if was_wfi:
            self._wfi_woken = True

        # 获取 cause 编码 (中断标志已嵌入)
        code = trap_cause_code(cause)
        exc_code = code & 0x7FFF_FFFF_FFFF_FFFF  # 去掉 bit 63

        # ---- 委派检查 ----
        # M 模式下永不委派; S/U 模式下根据 medeleg/mideleg 判断
        delegate = False
        if self.mode != RiscvMode.M:
            choice = (
                self.csrs["mideleg"].val
                if is_interrupt
                else self.csrs["medeleg"].val
            )
            delegate = bool(choice & (1 << exc_code))

        fn = self._trap_deliver_smode if delegate else self._trap_deliver_mmode
        fn(code, exc_code, tval, is_interrupt)

    # ---- S 模式 trap 投递 ----

    def _trap_deliver_smode(
        self,
        code: int,
        exc_code: int,
        tval: int,
        is_interrupt: bool,
    ) -> None:
        """将 trap 投递到 S 模式: 保存上下文到 S 模式 CSR 并跳转 stvec."""
        # 保存当前 PC 到 sepc
        self.sepc_val = self.pc

        # 设置 scause (中断标志位不变)
        self.scause_val = code

        # 设置 stval
        self.stval_val = tval

        # 更新 mstatus:
        #   SPIE <- SIE (保存进入 trap 前的中断使能)
        #   SIE  <- 0   (进入 trap 后关全局中断)
        #   SPP  <- 当前特权级
        mstatus = self.mstatus_val
        if mstatus & MSTATUS_SIE:
            mstatus |= MSTATUS_SPIE
        else:
            mstatus &= ~MSTATUS_SPIE
        mstatus &= ~MSTATUS_SIE

        # SPP <- 当前 mode (U=0, S=1)
        _spp_map = {RiscvMode.U: 0, RiscvMode.S: 1}
        spp_code = _spp_map.get(self.mode, 0)
        mstatus = (mstatus & ~MSTATUS_SPP) | (spp_code << 8)
        self.mstatus_val = mstatus

        # 切换到 S 模式
        self.mode = RiscvMode.S

        # 跳转到 stvec
        stvec = self.csrs["stvec"].val
        tvec_mode = stvec & 0x3
        tvec_base = stvec & ~0x3
        if tvec_mode == 0 or not is_interrupt:
            self.pc = tvec_base
        else:
            # vectored: 所有异常跳转 BASE, 中断跳转 BASE + 4 * exc_code
            self.pc = tvec_base + 4 * exc_code

    # ---- M 模式 trap 投递 ----

    def _trap_deliver_mmode(
        self,
        code: int,
        exc_code: int,
        tval: int,
        is_interrupt: bool,
    ) -> None:
        """将 trap 投递到 M 模式: 保存上下文到 M 模式 CSR 并跳转 mtvec."""
        self.mepc_val = self.pc  # 保存当前 PC
        self.mcause_val = code  # 设置 mcause
        self.mtval_val = tval  # 设置 mtval

        # 更新 mstatus:
        #   MPIE <- MIE
        #   MIE  <- 0
        #   MPP  <- 当前特权级
        mstatus = self.mstatus_val
        if mstatus & MSTATUS_MIE:
            mstatus |= MSTATUS_MPIE
        else:
            mstatus &= ~MSTATUS_MPIE
        mstatus &= ~MSTATUS_MIE

        # MPP <- 当前 mode
        _mpp_map = {RiscvMode.U: 0, RiscvMode.S: 1, RiscvMode.M: 3}
        mpp_code = _mpp_map.get(self.mode, 0)
        mstatus = (mstatus & ~MSTATUS_MPP) | (mpp_code << 11)

        # RISC-V spec: MPRV is cleared on trap entry to M-mode so the
        # handler can safely access its own stack/data without going
        # through the MMU translation of the previous privilege mode.
        mstatus &= ~(1 << 17)  # clear MPRV

        self.mstatus_val = mstatus

        # 切换到 M 模式
        self.mode = RiscvMode.M

        # 跳转到 mtvec
        mtvec = self.csrs["mtvec"].val
        tvec_mode = mtvec & 0x3
        tvec_base = mtvec & ~0x3
        if tvec_mode == 0 or not is_interrupt:
            self.pc = tvec_base
        else:
            self.pc = tvec_base + 4 * exc_code

    #  ECALL / EBREAK / MRET / SRET

    def trap_ill_instr(self, tval: int) -> None:
        """非法指令陷态: 携带该指令的编码作为 *tval*."""
        self.deliver_trap(TrapType.IllInstr, tval=tval, is_interrupt=False)

    def trap_ecall(
        self,
    ) -> None:
        """ECALL: 根据当前特权级触发相应的环境调用 trap."""
        _ecall_map: dict[RiscvMode, TrapType] = {
            RiscvMode.U: TrapType.EcallFromUmode,
            RiscvMode.S: TrapType.EcallFromSmode,
            RiscvMode.M: TrapType.EcallFromMmode,
        }
        cause = _ecall_map.get(self.mode)
        if cause is None:
            cause = TrapType.IllInstr
        self.deliver_trap(cause, tval=self.pc, is_interrupt=False)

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
        self.deliver_trap(TrapType.Breakpoint, tval=self.pc, is_interrupt=False)

    def trap_mret(
        self,
    ) -> None:
        """MRET: 从 M 模式 trap 返回.

        恢复进入 M 模式 trap 前保存的特权级和中断使能状态.
        仅在 M 模式下合法; 否则触发 IllInstr.
        """
        if self.mode != RiscvMode.M:
            self.deliver_trap(
                TrapType.IllInstr, tval=0x30200073, is_interrupt=False
            )
            return
        mstatus = self.mstatus_val

        # 恢复特权级
        mpp = (mstatus & MSTATUS_MPP) >> 11
        _mpp_to_mode = {0: RiscvMode.U, 1: RiscvMode.S, 3: RiscvMode.M}
        self.mode = _mpp_to_mode.get(mpp, RiscvMode.U)

        # 返回特权级低于 M 时清除 MPRV (RISC-V 特权规范 §3.3.2)
        if self.mode != RiscvMode.M:
            mstatus &= ~MSTATUS_MPRV

        # 恢复中断使能: MIE <- MPIE, 然后 MPIE <- 1
        if mstatus & MSTATUS_MPIE:
            mstatus |= MSTATUS_MIE
        else:
            mstatus &= ~MSTATUS_MIE
        mstatus |= MSTATUS_MPIE

        # MPP设置为U模式
        mstatus &= ~MSTATUS_MPP
        self.mstatus_val = mstatus
        self.pc = mask64(self.mepc_val)

    def trap_sret(
        self,
    ) -> None:
        """SRET: 从 S 模式 trap 返回.

        恢复进入 S 模式 trap 前保存的特权级和中断使能状态.
        在 S/M 模式下合法; U 模式下触发 IllInstr.
        mstatus.TSR=1 时 S 模式执行触发 IllInstr, M 模式不受该位约束.
        """
        if self.mode == RiscvMode.U or (
            self.mode == RiscvMode.S and self.mstatus_val & MSTATUS_TSR
        ):
            self.deliver_trap(
                TrapType.IllInstr, tval=0x10200073, is_interrupt=False
            )
            return
        mstatus = self.mstatus_val

        # 恢复特权级
        spp = (mstatus & MSTATUS_SPP) >> 8
        self.mode = RiscvMode.U if spp == 0 else RiscvMode.S

        # 返回特权级低于 M 时清除 MPRV (RISC-V 特权规范 §3.3.2)
        mstatus &= ~MSTATUS_MPRV

        # 恢复中断使能: SIE <- SPIE, 然后 SPIE <- 1
        if mstatus & MSTATUS_SPIE:
            mstatus |= MSTATUS_SIE
        else:
            mstatus &= ~MSTATUS_SIE
        mstatus |= MSTATUS_SPIE

        # SPP <- U
        mstatus &= ~MSTATUS_SPP
        self.mstatus_val = mstatus

        # PC <- sepc
        self.pc = mask64(self.sepc_val)

        # 不在此处清除 _wfi_woken (同 trap_mret 的注释说明).

    #  WFI (Wait For Interrupt) — 低功耗等待

    def handle_wfi(
        self,
        instr: int,
    ) -> None:
        """WFI 指令: 若已有待处理的使能中断则立即返回 (NOP);
        否则 hart 进入等待状态, 由中断唤醒.

        RISC-V Privileged Spec §3.3.5:
        - WFI 是一个 hint; 实现可将其视为 NOP
        - 若中断已挂起且使能, WFI 不等待, 继续执行
        - 等待状态下中断挂起且使能时 hart 被唤醒
        - 唤醒后 PC 指向 WFI 下一条指令; 若中断可被响应则走正常中断处理
        - mstatus.TW=1 且非 M 模式时执行 WFI -> IllInstr

        注意: 等待期间不检查 mstatus.MIE, 仅 mip & mie 非零即可唤醒.
        """
        # 超时等待位 TW 检查: 非 M 模式下 mstatus.TW=1 则触发非法指令异常
        if self.mode != RiscvMode.M and self.mstatus_val & MSTATUS_TW:
            self.deliver_trap(TrapType.IllInstr, tval=instr, is_interrupt=False)
            return

        # 刚被中断唤醒 (MRET 回到 WFI): 视为 NOP, 推进 PC 以允许
        # while (state != READY) wfi() 轮询循环在 trap handler 返回后
        # 重新检查状态条件. 若仍不满足, 下次 WFI 会正常进入等待.
        if self._wfi_woken:
            self._wfi_woken = False
            return

        # 检查是否已有待处理且使能的中断
        # 若 mip & mie 非零, 立即返回 (NOP, PC 将 +4)
        if self.mip_val & self.mie_val:
            return  # 正常返回, 调用方会将 PC+4

        # 无可处理中断则进入等待状态, 重置唤醒标记
        self._waiting = True
        self._wfi_woken = False

    def sync_pending_interrupts(self) -> None:
        """把全部硬件中断源的挂起状态写入 mip CSR.

        中断源包括 CLINT 的 MSIP/MTIP、STIP, 以及 IMSIC 或 PLIC 给出的
        MEIP/SEIP. STIP 取 sstc 的 stimecmp 比较结果; 未使用 sstc 时取软件
        写入的 mip.STIP. mip 中由硬件驱动的位被当前状态替换, 已撤除的中断源
        不会残留. mie 的使能位由受调试程序自行设置, 同步时不改变.
        """
        ctrl = self._interrupt_ctrl
        if ctrl is None:
            return

        # 将 CLINT 中断状态同步到 mip CSR
        _, mip_bits, _ = ctrl.check_interrupt(self.id)

        # STIP: sstc 的 stimecmp, 或未使用 sstc 时软件写入的 mip.STIP.
        # CLINT.check_interrupt 只返回 MSIP/MTIP, 不含 STIP, 故需在此补齐.
        mip_bits, _ = self._resolve_stip(mip_bits, ctrl)

        # AIA IMSIC 或 PLIC 外部中断 (MEIP/SEIP). IMSIC 存在时总是查询它:
        # get_pending_mip 的原始 eip 回退在 eidelivery=0 时仍能报告 IPI.
        ext_mip = 0
        if self._imsic is not None:
            ext_mip = self._imsic.get_pending_mip(self.id)
        if ext_mip == 0 and self._plic is not None:
            ext_mip = self._plic.get_pending_mip(self.id)
        mip_bits |= ext_mip

        self.update_hw_mip(mip_bits)

    def wake_hart_from_wfi(self) -> bool:
        """判定 hart 是否应退出 WFI 等待, 命中时清除等待状态.

        调用前须先经 sync_pending_interrupts 把硬件中断源写入 mip.

        WFI 的 NOP 条件 (RISC-V spec §3.6.1) 只要求任一中断挂起且该中断源在 mie
        CSR 中使能, 不要求全局中断使能 mstatus.MIE. 没有任何中断源挂起, 或挂起
        的中断源均未使能时, hart 继续等待.

        唤醒时置位 _wfi_woken, 供紧随其后执行的第一条 WFI 按 NOP 处理, 使
        while (cond) wfi(); 形式的循环得以重新检查条件.
        """
        if (
            not self._waiting
            or self._halted
            or self._interrupt_ctrl is None
            or self.mip_val & HW_MIP_MASK == 0
            or (self.mip_val & self.mie_val) == 0
        ):
            # 2. 没有任何硬件中断源挂起时不唤醒
            # 3. 唤醒条件取 mip & mie
            return False

        self._waiting = False
        self._wfi_woken = True
        return True

    def check_pending_interrupts(self) -> bool:
        """在指令边界检查是否有待处理且使能的中断.

        若有, 则通过 _take_trap 注入中断并返回 True;
        否则返回 False.

        优先级: MEI > MSI > MTI > SEI > SSI > STI
        (RISC-V Privileged Spec §3.1.9)

        支持通过 mideleg 将中断委派到 S 模式处理:
        - M 模式 + MIE=0: 全局关中断, 不响应任何中断
        - S 模式 + SIE=0: 仅非委派 (M 级) 中断可抢占; 已委派中断被阻塞
        - U 模式: 全部中断全局使能
        """
        if self._interrupt_ctrl is None:
            return False

        ctrl = self._interrupt_ctrl

        # 1. CLINT: 定时器 + 软件中断
        has_pending, mip_bits, _ = ctrl.check_interrupt(self.id)

        # 2. STIP: sstc 的 stimecmp, 或未使用 sstc 时软件写入的 mip.STIP
        mip_bits, has_sti = self._resolve_stip(mip_bits, ctrl)
        has_pending = has_pending or has_sti

        # 3. 外部中断: IMSIC (AIA) 或 PLIC (legacy) — MEIP/SEIP
        #    IMSIC 通过 eidelivery 控制当前谁在驱动外部中断线:
        #    eidelivery=1 -> MSI 模式, IMSIC eip/eie 驱动 MEIP/SEIP.
        #    eidelivery=0 -> legacy 模式, ext_irq drain 驱动 MEIP/SEIP.
        ext_mip = 0
        if self._imsic is not None:
            ext_mip = self._imsic.get_pending_mip(self.id)
        if ext_mip == 0 and self._plic is not None:
            ext_mip = self._plic.get_pending_mip(self.id)

        # 合并全部硬件中断源
        mip_bits = mip_bits | ext_mip

        # 更新 mip CSR: 用当前硬件状态替换硬件源位, 保留软件写入位.
        # 必须在 early return 之前执行 — 即使无 pending 中断, 也要清除已撤除的
        # 硬件源位, 如 MSIP 清零后 mip.MSIP 需同步为 0, 否则旧位残留
        # 导致下次 mip & mie 仍命中, 随后出现 MSIP 风暴.
        self.update_hw_mip(mip_bits)

        if not has_pending and ext_mip == 0:
            return False

        # M 模式且 MIE=0 则关闭全局中断
        if self.mode == RiscvMode.M and not self.mie:
            return False

        mie = self.mie_val
        masked = self.mip_val & mie
        if masked == 0:
            return False

        # S 模式全局中断使能 (用于已委派的中断).
        # 用预计算 mode int 替代 .value property 访问.
        mode_int = self.mode.value
        mideleg = self.csrs["mideleg"].val
        s_mode_global = mode_int < MODE_S_VALUE or (
            self.mode == RiscvMode.S and self.sie
        )

        ret = False
        # 按优先级找最高优先级的使能中断.
        # 使用模块级预计算常量, 避免每条指令分配 list + 6 tuple.
        for mask, trap_type in INT_PRIORITY:
            if not (masked & mask) or ((mideleg & mask) and not s_mode_global):
                # 已委派到 S 的中断: 需检查 S 模式全局使能
                continue
            self.deliver_trap(trap_type, tval=0, is_interrupt=True)
            ret = True
            break
        return ret

    def deliver_trap_nested_enabled(
        self,
        cause: TrapType,
        tval: int = 0,
        is_interrupt: bool = False,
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

        code = trap_cause_code(cause)
        exc_code = code & 0x7FFF_FFFF_FFFF_FFFF

        delegate = False
        if self.mode != RiscvMode.M:
            choice = (
                self.csrs["mideleg"].val
                if is_interrupt
                else self.csrs["medeleg"].val
            )
            delegate = bool(choice & (1 << exc_code))

        fn = self._trap_deliver_smode if delegate else self._trap_deliver_mmode
        fn(code, exc_code, tval, is_interrupt)

    def check_pending_interrupts_nested_enabled(
        self,
    ) -> bool:
        """check_pending_interrupts 的嵌套中断变体.

        使用 deliver_trap_nested_enabled 而非 deliver_trap,
        使得嵌套中断不会触发连续 trap 计数.
        由开启嵌套中断的 trap handler (如汇编中的 s_trap_handler_nested_enabled)
        通过重新使能 SIE 后交由指令边界的本函数处理.
        """
        if self._interrupt_ctrl is None:
            return False

        ctrl = self._interrupt_ctrl

        # 1. CLINT: 定时器 + 软件中断
        has_pending, mip_bits, _ = ctrl.check_interrupt(self.id)

        # 2. STIP: sstc 的 stimecmp, 或未使用 sstc 时软件写入的 mip.STIP
        mip_bits, has_sti = self._resolve_stip(mip_bits, ctrl)
        has_pending = has_pending or has_sti

        # 3. 外部中断: IMSIC (AIA) 或 PLIC (legacy) — MEIP/SEIP
        #    IMSIC 通过 eidelivery 控制当前谁在驱动外部中断线:
        #    eidelivery=1 -> MSI 模式, IMSIC eip/eie 驱动 MEIP/SEIP.
        #    eidelivery=0 -> legacy 模式, ext_irq drain 驱动 MEIP/SEIP.
        ext_mip = 0
        if self._imsic is not None:
            ext_mip = self._imsic.get_pending_mip(self.id)
        if ext_mip == 0 and self._plic is not None:
            ext_mip = self._plic.get_pending_mip(self.id)

        # 合并全部硬件中断源
        mip_bits = mip_bits | ext_mip

        # 更新 mip CSR: 用当前硬件状态替换硬件源位, 保留软件写入位.
        self.update_hw_mip(mip_bits)

        if (
            not has_pending
            and ext_mip == 0
            or self.mode == RiscvMode.M
            and not self.mie
        ):
            return False

        masked = self.mip_val & self.mie_val
        if masked == 0:
            return False

        mideleg = self.csrs["mideleg"].val
        s_mode_global = self.mode.value < RiscvMode.S.value or (
            self.mode == RiscvMode.S and self.sie
        )

        # 使用模块级预计算常量, 避免每条指令分配 list + 6 tuple.
        ret = False
        for mask, trap_type in INT_PRIORITY:
            if not (masked & mask) or ((mideleg & mask) and not s_mode_global):
                continue
            self.deliver_trap_nested_enabled(
                trap_type,
                tval=0,
                is_interrupt=True,
            )
            ret = True
            break
        return ret

    def _read_ip_csr(self, csr_name: str) -> int:
        """读取 mip/sie/sip.

        mip 的读出值含软件位 SEIP; sie 取 mie, sip 取 mip, 两者只保留
        mideleg 置位的位.
        """
        base = self.mie_val if csr_name == "sie" else self.mip_val
        if csr_name == "mip":
            return base
        return base & self._csr_read_raw("mideleg")

    def _read_imsic_csr(self, csr_name: str) -> int | None:
        """读取 IMSIC 间接访问 CSR; 非此类 CSR 返回 None."""
        if csr_name in ("miselect", "siselect"):
            return (
                self._imsic_select_m
                if csr_name == "miselect"
                else self._imsic_select_s
            )
        if csr_name in ("mireg", "sireg"):
            return self._read_imsic_reg(csr_name)
        if csr_name in ("mtopi", "stopi"):
            return self._imsic_read_topi(csr_name)
        if csr_name in ("mtopei", "stopei"):
            return self._read_imsic_topei(csr_name)
        if csr_name in _UNUSED_IMSIC_CSRS:
            return 0
        return None

    def _read_imsic_reg(self, csr_name: str) -> int:
        """读取 mireg/sireg: 按 miselect/siselect 指定的寄存器."""
        if csr_name == "mireg":
            return self._imsic.csr_read(self.id, "M", self._imsic_select_m)
        return self._imsic.csr_read(self.id, "S", self._imsic_select_s)

    def _imsic_read_topi(self, csr_name: str) -> int:
        """读取 mtopi/stopi."""
        return self._read_mtopi() if csr_name == "mtopi" else self._read_stopi()

    def _read_imsic_topei(self, csr_name: str) -> int:
        """读取 mtopei/stopei, 并清除对应 IPI 的中断挂起位."""
        return (
            self._read_mtopei() if csr_name == "mtopei" else self._read_stopei()
        )

    def _read_mtopei(self) -> int:
        """读取 mtopei; IID=3 时清除 MSIP."""
        val = self._imsic.read_topei(self.id, "M")
        # Clear MSIP for IID=3 (mirrors Rust MTOPEI read handler).
        if val != 0 and mask16(val >> 16) == 3:
            self.mip_raw_val &= ~(1 << 3)
        return val

    def _read_stopei(self) -> int:
        """读取 stopei; IID=1 时清除 SSIP."""
        val = self._imsic.read_topei(self.id, "S")
        if val != 0 and mask16(val >> 16) == 1:
            self.mip_raw_val &= ~(1 << 1)
        return val

    def _write_warl_csr(self, csr_name: str, val: int) -> bool:
        """写入带 WARL 约束或只读派生位的 CSR; 返回是否已处理."""
        if csr_name == "mstatus":
            self._write_mstatus(val)
        elif csr_name == "misa":
            # misa 为 WARL, 写入被忽略
            pass
        elif csr_name in ("mepc", "sepc"):
            masked = self._xepc_warl(val)
            self._csr_write_raw(csr_name, masked)
        elif csr_name in ("mtvec", "stvec"):
            # MODE 只有 0 (direct) 与 1 (vectored) 两种编码, 保留编码的写入被
            # 忽略
            if (val & 0b11) < 2:
                self._csr_write_raw(csr_name, val)
        else:
            return False
        return True

    def _write_stimecmph(self, csr_name: str, val: int) -> None:
        """写入 stimecmph (RV32 only): 合并到 stimecmp 的高 32 位."""
        cur = mask32(self._csr_read_raw("stimecmp"))
        merged = cur | (mask32(val) << 32)
        self._csr_write_raw("stimecmp", merged)
        self._csr_write_raw(csr_name, mask32(val))
        self._eval_stip(merged)

    def _xepc_warl(self, val: int) -> int:
        """mepc/sepc 的低位按 IALIGN 取零: 有 C 扩展时只清 bit 0, 否则清
        bit 1."""
        if self.ratified_hart_attrs.has_ext("c"):
            return val & ~1
        return val & ~3

    def _write_mstatus(self, val: int) -> None:
        """写入 mstatus: SD 与 UXL 为只读派生位, 写入被忽略."""
        mstatus = val & ~(MSTATUS_SD | MSTATUS_UXL)
        self._csr_write_raw("mstatus", mstatus | _derive_sd(mstatus))

    def _write_sstatus(self, val: int) -> None:
        """写入 sstatus: 仅更新 mstatus 中 sstatus 可见且可写的位."""
        mstatus = self._csr_read_raw("mstatus")
        mstatus = (mstatus & ~_SSTATUS_WRITABLE_MASK) | (
            val & _SSTATUS_WRITABLE_MASK
        )
        mstatus = (mstatus & ~MSTATUS_SD) | _derive_sd(mstatus)
        self._csr_write_raw("mstatus", mstatus)
        self._csr_write_raw("sstatus", mstatus & SSTATUS_MASK)

    def _write_sie(self, val: int) -> None:
        """写入 sie: 只有 mideleg 委派的位可通过 S 模式写."""
        mideleg = self._csr_read_raw("mideleg")
        old_mie = self._csr_read_raw("mie")
        new_mie = (old_mie & ~mideleg) | (val & mideleg)
        self._csr_write_raw("mie", new_mie)

    def _write_mip(self, val: int, write_mask: int | None = None) -> None:
        """写入 mip: 只有 SSIP 与 STIP 的存储值可被软件写入, 其余位只读.

        STIP 可写: 设备树未声明 sstc 时, M 模式固件以 mtimecmp 承担 S 模式定时
        器, 到期经 ``csrw mip`` 置位 STIP, 并重新装定 mtimecmp 时清除该位; S
        模式一侧经 sip 只读地看到该位, 据此进入定时器陷态.

        SEIP 的写入只改变软件位: 读出的 SEIP 是软件位与外部中断线的或, 外部线
        的取值由中断控制器给出, 不因写入本寄存器而改变.

        write_mask 为指令实际改写的位, None 表示全部位. 掩码不含 bit 9 时软件位
        保持不变: CSRRS 与 CSRRC 的写入值由读出值算出, 其 bit 9 含外部中断线
        的当前取值. 掩码含 bit 9 时软件位取 val 的 bit 9.
        """
        writable_mask = (1 << 1) | (1 << 5)
        if write_mask is not None:
            writable_mask &= write_mask
        old_mip = self._csr_read_raw("mip")
        new_mip = (old_mip & ~writable_mask) | (val & writable_mask)
        self._csr_write_raw("mip", new_mip)
        if write_mask is None or (write_mask & (1 << 9)):
            self._software_seip = (val >> 9) & 1

    def _write_sip(self, val: int) -> None:
        """写入 sip: 唯一可写位是 SSIP (bit 1)."""
        # sip 并非对所有 mideleg 委派位都可写: STIP (bit 5) 由 SSTC 定时器
        # 硬件驱动, SEIP (bit 9) 由 PLIC 硬件驱动, 均不得被 `csrw sip` 覆写.
        # 飞地上下文切换 (csr_write(CSR_SIP, saved)) 写回陈旧 sip, 覆写
        # SEIP/STIP 会丢失挂起的外设/定时器中断 (飞地回归测试后输入冻结).
        old_mip = self._csr_read_raw("mip")
        new_mip = (old_mip & ~(1 << 1)) | (val & (1 << 1))
        self._csr_write_raw("mip", new_mip)

    def _write_csr_imsic(self, csr_name: str, val: int) -> bool:
        """处理 IMSIC 间接访问 CSR 的写入; 返回是否已处理."""
        if csr_name == "miselect":
            self._imsic_select_m = mask32(val)
            self._csr_write_raw(csr_name, self._imsic_select_m)
        elif csr_name == "siselect":
            self._imsic_select_s = mask32(val)
            self._csr_write_raw(csr_name, self._imsic_select_s)
        elif csr_name == "mireg":
            self._imsic.csr_write(self.id, "M", self._imsic_select_m, val)
        elif csr_name == "sireg":
            self._imsic.csr_write(self.id, "S", self._imsic_select_s, val)
        elif csr_name in ("stopei", "mtopei"):
            self._write_topei(csr_name, val)
        elif csr_name in ("stopi", "mtopi"):
            self._write_topi(csr_name, val)
        else:
            return False
        return True

    def _write_topei(self, csr_name: str, val: int) -> None:
        """写入 stopei/mtopei: 按 AIA 规范 claim 指定的 IID."""
        iid = (val >> 16) & 0x7FF
        if iid == 0:
            return
        priv = "S" if csr_name == "stopei" else "M"
        self._imsic.clear_ip_number(self.id, priv, iid)
        # IPI IID 对应 MSIP/SSIP, 一并清除其挂起位 (与 _read_mtopei 同理).
        self.mip_raw_val &= ~(1 << iid)

    def _write_topi(self, csr_name: str, val: int) -> None:
        """写入 stopi/mtopi: 按 AIA 规范 claim 指定的 IID."""
        iid = (val >> 16) & 0x7FF
        if csr_name == "mtopi":
            self._claim_mtopi(iid)
        else:
            self._claim_stopi(iid)

    def _claim_mtopi(self, iid: int) -> None:
        """claim mtopi; 定时器中断的 mtimecmp 已到期时推后 4 个周期."""
        mip_clr = self._imsic.claim_mtopi_iid(self.id, iid)
        self.mip_raw_val &= ~mip_clr
        # IRQ_M_TIMER: bump mtimecmp
        if iid != 7 or self._interrupt_ctrl is None:
            return
        now = self._interrupt_ctrl.get_mtime()
        mtc = self._interrupt_ctrl.get_mtimecmp(self.id)
        if 0 < mtc <= now:
            self._interrupt_ctrl.set_mtimecmp(self.id, now + 4)

    def _claim_stopi(self, iid: int) -> None:
        """claim stopi; 定时器中断的 stimecmp 已到期时推后 4 个周期."""
        mip_clr = self._imsic.claim_stopi_iid(self.id, iid)
        self.mip_raw_val &= ~mip_clr
        if iid != 5:  # IRQ_S_TIMER: bump stimecmp
            return
        stc, now = 0, 0
        if "stimecmp" in self.csrs:
            stc = self._csr_read_raw("stimecmp")
        if self._interrupt_ctrl:
            now = self._interrupt_ctrl.get_mtime()
        if 0 < stc <= now:
            self._csr_write_raw("stimecmp", now + 4)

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

    def _eval_stip(self, stimecmp_val: int) -> None:
        """Immediately re-evaluate mip.STIP after stimecmp write.

        Python 步骤路径: 单线程执行期间 mtime 不会被并发推进
        Rust 加速执行引擎路径由 csr.rs 的 write_stimecmp 承担同一语义并按自身的
        指令计数设定 deadline. 该行为决定内核的 stopi 循环能否退出.
        """
        self._stip_deadline = 0
        if self._interrupt_ctrl is None:
            return
        now = self._interrupt_ctrl.get_mtime()
        if stimecmp_val > 0 and now >= stimecmp_val:
            self.mip_raw_val |= 1 << 5
        else:
            self.mip_raw_val &= ~(1 << 5)

    @staticmethod
    def _timer_pending(mtime: int, cmp: int) -> bool:
        """True if *mtime* has reached the non-zero comparator *cmp*."""
        return cmp > 0 and mtime >= cmp

    def _read_mtopi(self) -> int:
        """
        Machine Top Interrupt (0xFB0).  Priority: MEI(11) > MSI(3) > MTI(7).

        Per AIA spec, mtopi returns the MAJOR identity.  ALL IMSIC M-file
        interrupts — external (IID >= 6) and the IPI (minor identity 1) — are
        delivered via MEIP and reported as IID=11 (MEI); the actual minor
        identity is read from MTOPEI.
        """
        if self._imsic:
            topei = self._imsic.peek_topei(self.id, "M")
            if topei != 0:
                # All IMSIC M-file interrupts (IPI + external) -> MEI=11.
                # The IPI minor identity (1) is NOT a major identity — the
                # IMSIC delivers it via MEIP, and the minor identity is
                # revealed only via MTOPEI.
                prio = topei & 0xFF
                return (11 << 16) | prio
        if (self.mip_val & self.mie_val) & (1 << 3):
            val = (3 << 16) | 1
            # Clear MSIP — mirrors Rust compute_mtopi.
            # Prevents re-delivery after the M-mode handler has claimed the IPI
            # via MTOPEI.  The handler must call sbi_ipi_raw_clear(0) to
            # clear the CLINT level bit for the next IPI.
            self.mip_raw_val &= ~(1 << 3)
            return val
        if self._interrupt_ctrl and (self.mie_val & (1 << 7)):
            now = self._interrupt_ctrl.get_mtime()
            mtc = self._interrupt_ctrl.get_mtimecmp(self.id)
            if self._timer_pending(now, mtc):
                val = (7 << 16) | 1
                return val
        return 0

    def _read_stopi(self) -> int:
        """Supervisor Top Interrupt (0xDB0).  Priority: SEI(9) > SSI(1) >
        STI(5).

        Per AIA spec, stopi returns the MAJOR identity.  ALL IMSIC S-file
        interrupts — external (IID >= 6) and the IPI (minor identity 1) — are
        delivered via SEIP and reported as IID=9 (SEI); the actual minor
        identity is read from STOPEI.
        """
        if self._imsic:
            topei = self._imsic.peek_topei(self.id, "S")
            if topei != 0:
                # All IMSIC S-file interrupts (IPI + external) -> SEI=9.
                # The IPI minor identity (1) is NOT a major identity — the
                # IMSIC delivers it via SEIP, and the minor identity is
                # revealed only via STOPEI.
                prio = topei & 0xFF
                return (9 << 16) | prio
        if (self.mip_val & self.mie_val) & (1 << 1):
            val = (1 << 16) | 1
            # Clear SSIP — mirrors Rust compute_stopi.
            # In AIA mode SSIP normally comes through IMSIC S-file (eip[1] ->
            # STOPEI claim), but when falling through to this legacy path the
            # bit must be cleared to prevent re-delivery.
            self.mip_raw_val &= ~(1 << 1)
            return val
        # STIP 对应 IID=5, 即 IRQ_S_TIMER. stimecmp 为 0 表示本 hart 未使用 sstc
        # 定时器, 例如设备树未声明 sstc 时固件以 mtimecmp 承担 S 模式定时器并经
        # ``csrw mip`` 置位 mip.STIP, 此时挂起状态取该位; stimecmp 不为 0 时挂起
        # 状态只取定时器比较结果, 固件上调 stimecmp 后不得因 mip.STIP 仍置位而
        # 再次返回 IID=5.
        if self.mie_val & (1 << 5):
            stc = (
                self._csr_read_raw("stimecmp") if "stimecmp" in self.csrs else 0
            )
            if stc == 0:
                if self.mip_val & (1 << 5):
                    return (5 << 16) | 1
            elif self._interrupt_ctrl and self._timer_pending(
                self._interrupt_ctrl.get_mtime(), stc
            ):
                return (5 << 16) | 1
        return 0

    @property
    def mip_val(self) -> int:
        """读取 mip CSR (中断挂起寄存器).

        位 9 读出的是软件位与外部中断线的或; 存储值只保存外部线的取值.
        """
        return self.csrs["mip"].val | (self._software_seip << 9)

    @mip_val.setter
    def mip_val(self, v: int):
        self._csr_write_raw("mip", v & ~(1 << 9))
        self._software_seip = (v >> 9) & 1

    @property
    def mip_raw_val(self) -> int:
        """mip 的存储值: 由中断控制器与 CLINT 驱动的位, 不含软件位 SEIP.

        内部清除挂起位的代码经此属性读写, 避免把外部线的当前取值写入软件位.
        """
        return self.csrs["mip"].val

    @mip_raw_val.setter
    def mip_raw_val(self, v: int):
        self._csr_write_raw("mip", v)

    @property
    def mie_val(self) -> int:
        """读取 mie CSR (中断使能寄存器)."""
        return self.csrs["mie"].val
