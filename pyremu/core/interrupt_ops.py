# SPDX-LICENSE-IDENTIFIER: MIT
"""中断检查、挂起位维护与 IMSIC CSR 的操作类."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyremu.core.priv_defs import (
    HSTATUS_VGEIN,
    HVIP_MASK,
    MIP_SGEIP,
    MIP_VSEIP,
    MIP_VSTIP,
    MSTATUS_SIE,
    RiscvMode,
    VSIP_TO_HVIP_SHIFT,
    VSIP_VALID_MASK,
)
from pyremu.core.trap_def import (
    HW_MIP_MASK,
    INT_PRIORITY,
    MODE_S_VALUE,
    TrapInfo,
    TrapType,
)
from pyremu.core.trap_handler import TrapOps
from pyremu.interrupt.controller import INT_SOURCE_MIP_MASK, IntSource
from pyremu.utils.mask import mask16, mask32, mask64

if TYPE_CHECKING:
    from pyremu.interrupt.controller import InterruptController

InterruptBinding = tuple[int, TrapType]
InterruptBindings = tuple[InterruptBinding, ...]
StipResolution = tuple[int, bool]

# IMSIC 的实现不提供 mireg2 至 mireg6、sireg2 至 sireg6 与对应的 VS 寄存器,
# 读回零.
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
        "vsireg2",
        "vsireg3",
        "vsireg4",
        "vsireg5",
        "vsireg6",
    }
)


# HS 级处理的中断挂起位与 trap 类型, 按默认优先级排列.
_HS_VS_INTERRUPTS: InterruptBindings = (
    (1 << 10, TrapType.HmodeExternInterrupt),
    (1 << 2, TrapType.HmodeSoftInterrupt),
    (1 << 6, TrapType.HmodeTimerInterrupt),
)
# 委派到 VS 的中断挂起位与 trap 类型.
_VS_INTERRUPTS: InterruptBindings = (
    (1 << 10, TrapType.VSmodeExternInterrupt),
    (1 << 2, TrapType.VSmodeSoftInterrupt),
    (1 << 6, TrapType.VSmodeTimerInterrupt),
)


class InterruptOps(TrapOps):
    """中断挂起检查、WFI 唤醒与 IMSIC 间接 CSR 的操作类."""

    def update_hw_mip(self, hw_mip_bits: int) -> None:
        """用当前硬件状态替换 mip CSR 中的硬件源位.

        与简单的 `current_mip | hw_mip_bits` 不同,
        此函数清除已不再被硬件源断言的位, 防止中断源撤除后无限重投递.
        """
        current = self._csr_read_raw("mip")
        merged = (current & ~HW_MIP_MASK) | hw_mip_bits
        # 硬件位未变化时省去一次 CSR 写入, 否则每条指令边界都会调用本函数.
        if merged != current:
            self._csr_write_raw("mip", merged)

    def _resolve_stip(
        self,
        mip_bits: int,
        ctrl: InterruptController,
    ) -> StipResolution:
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

    def sync_pending_interrupts(self) -> None:
        """把全部硬件中断源的挂起状态写入 mip CSR.

        中断源包括 CLINT 的 MSIP/MTIP、STIP, 以及 IMSIC 或 PLIC 给出的
        MEIP/SEIP. STIP 取 sstc 的 stimecmp 比较结果; 未使用 sstc 或
        stimecmp 为 0 时取软件写入的 mip.STIP. mip 中由硬件驱动的位被当前
        状态替换, 已撤除的中断源不会残留. mie 的使能位由受调试程序自行设置,
        同步时不改变.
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

    def _all_pending_bits(self) -> int:
        """当前全部中断挂起位: mip 的读出值."""
        return self.mip_val

    def wake_hart_from_wfi(self) -> bool:
        """判定 hart 是否应退出 WFI 等待, 命中时清除等待状态.

        调用前须先经 sync_pending_interrupts 把硬件中断源写入 mip.
        WFI 的 NOP 条件只要求任一中断挂起且该中断源已使能, 不要求全局中断
        使能. M 模式下已委派到 S 的中断不参与唤醒.
        """
        if not self._waiting or self._halted or self._interrupt_ctrl is None:
            return False
        hie = self._csr_read_raw("hie")
        wake_mask = self.mie_val | hie
        if self.is_virtual:
            vsie = self._csr_read_raw("vsie") & VSIP_VALID_MASK
            wake_mask |= vsie << VSIP_TO_HVIP_SHIFT
        wake_bits = self._all_pending_bits() & wake_mask
        if self.mode == RiscvMode.M:
            wake_bits &= ~self._mideleg_val()
        if wake_bits == 0:
            return False
        self._waiting = False
        self._wfi_woken = True
        return True

    def _mideleg_val(self) -> int:
        """mideleg CSR 的存储值."""
        return self._csr_read_raw("mideleg")

    def _sync_hardware_interrupts(self) -> int:
        """同步硬件中断源到 mip 并返回全部挂起位."""
        ctrl = self._interrupt_ctrl
        if ctrl is None:
            return 0
        _, mip_bits, _ = ctrl.check_interrupt(self.id)
        mip_bits, _ = self._resolve_stip(mip_bits, ctrl)
        ext_mip = 0
        if self._imsic is not None:
            ext_mip = self._imsic.get_pending_mip(self.id)
        if ext_mip == 0 and self._plic is not None:
            ext_mip = self._plic.get_pending_mip(self.id)
        self.update_hw_mip(mip_bits | ext_mip)
        return self._all_pending_bits()

    def _select_pending_interrupt(
        self,
        pending: int,
    ) -> TrapType | None:
        """按优先级选出当前可投递的最高优先级中断类型."""
        if self.mode == RiscvMode.M and not self.mie:
            return None
        masked = pending & self.mie_val
        mideleg = self._mideleg_val()
        mode_int = self.mode.value
        hs_global = (
            self.is_virtual
            or mode_int < MODE_S_VALUE
            or (self.mode == RiscvMode.S and self.sie)
        )
        for mask, trap_type in INT_PRIORITY:
            if not (masked & mask):
                continue
            if (mideleg & mask) and not hs_global:
                continue
            return trap_type
        if not hs_global:
            return None
        hie = self._csr_read_raw("hie") | self.mie_val
        hideleg = self._csr_read_raw("hideleg")
        h_pending = pending & hie
        if h_pending & MIP_SGEIP:
            return TrapType.SmodeGuestExternInterrupt
        for bit, trap_type in _HS_VS_INTERRUPTS:
            if not (h_pending & bit) or (hideleg & bit):
                continue
            return trap_type
        return self._select_vs_interrupt(pending, hideleg)

    def _select_vs_interrupt(
        self,
        pending: int,
        hideleg: int,
    ) -> TrapType | None:
        """虚拟模式下按 hideleg 与 vsie 选择可投递的 VS 级中断."""
        if not self.is_virtual:
            return None
        vs_global = self.mode == RiscvMode.U or (
            self.mode == RiscvMode.S
            and self._csr_read_raw("vsstatus") & MSTATUS_SIE
        )
        if not vs_global:
            return None
        vsie = self._csr_read_raw("vsie") & VSIP_VALID_MASK
        for bit, trap_type in _VS_INTERRUPTS:
            if (
                pending & bit
                and hideleg & bit
                and vsie & (bit >> VSIP_TO_HVIP_SHIFT)
            ):
                return trap_type
        return None

    def check_pending_interrupts(self) -> bool:
        """在指令边界检查是否有待处理且使能的中断.

        优先级依次为 M 级、HS 级与 VS 级, 同级内按规范默认优先级.
        投递后返回 True.
        """
        if self._interrupt_ctrl is None:
            return False
        pending = self._sync_hardware_interrupts()
        trap_type = self._select_pending_interrupt(pending)
        if trap_type is None:
            return False
        self.deliver_trap(
            trap_type,
            tval=0,
            info=TrapInfo(is_interrupt=True),
        )
        return True

    def check_pending_interrupts_nested_enabled(
        self,
    ) -> bool:
        """check_pending_interrupts 的嵌套中断变体."""
        if self._interrupt_ctrl is None:
            return False
        pending = self._sync_hardware_interrupts()
        trap_type = self._select_pending_interrupt(pending)
        if trap_type is None:
            return False
        self.deliver_trap_nested_enabled(
            trap_type,
            tval=0,
            info=TrapInfo(is_interrupt=True),
        )
        return True

    def _selected_guest_index(self) -> int:
        """hstatus.VGEIN 选中的 guest interrupt file 编号."""
        return (self._csr_read_raw("hstatus") & HSTATUS_VGEIN) >> 12

    def _guest_pending_mask(self) -> int:
        """本 hart 上可投递 guest interrupt file 的位掩码."""
        if self._imsic is None:
            return 0
        return self._imsic.guest_pending_mask(self.id)

    def _has_sgeip(self) -> bool:
        """hgeip 与 hgeie 同时置位的位非零时置位 SGEIP."""
        if self._imsic is None:
            return False
        hgeie = self._csr_read_raw("hgeie")
        if not hgeie:
            return False
        return bool(self._guest_pending_mask() & hgeie)

    def _vstip_pending(self) -> bool:
        """虚拟定时器是否到期: mtime + htimedelta >= vstimecmp."""
        if self._interrupt_ctrl is None:
            return False
        if not self.ratified_hart_attrs.has_ext("sstc"):
            return False
        vstc = self._csr_read_raw("vstimecmp")
        if vstc == 0:
            return False
        now = mask64(
            self._interrupt_ctrl.get_mtime() + self._csr_read_raw("htimedelta")
        )
        return now >= vstc

    def _virtual_pending_bits(self) -> int:
        """mip/hvip 位域的 VS 级中断挂起位.

        hvip 的软件写入位与 hstatus.VGEIN 所选 guest file 的外部中断线取或,
        并合并 vstimecmp 到期产生的 VSTIP.
        """
        bits = self._csr_read_raw("hvip") & HVIP_MASK
        guest_index = self._selected_guest_index()
        if guest_index != 0 and self._imsic is not None:
            if self._imsic.guest_file_pending(self.id, guest_index):
                bits |= MIP_VSEIP
        if self._vstip_pending():
            bits |= MIP_VSTIP
        return bits

    def _hypervisor_pending_bits(self) -> int:
        """hip 的读出值: VS 级挂起位与 SGEIP."""
        bits = self._virtual_pending_bits()
        if self._has_sgeip():
            bits |= MIP_SGEIP
        return bits

    def _read_ip_csr(self, csr_name: str) -> int:
        """读取 mip/sie/sip 及虚拟化模式的 vsie/vsip 视图.

        mip 的读出值含软件位 SEIP、VS 级中断位与 SGEIP; sie 取 mie, sip 取
        mip, 两者只保留 mideleg 置位的位. vsip 由 VS 级中断挂起位投影得到.
        """
        if csr_name == "vsie":
            return self._csr_read_raw("vsie") & VSIP_VALID_MASK
        if csr_name == "vsip":
            return self._virtual_pending_bits() >> VSIP_TO_HVIP_SHIFT
        if csr_name == "hgeip":
            return self._guest_pending_mask()
        if csr_name == "hgeie":
            mask = (
                self._imsic.guest_file_mask() if self._imsic is not None else 0
            )
            return self._csr_read_raw("hgeie") & mask
        base = self.mie_val if csr_name == "sie" else self.mip_val
        if csr_name == "mip":
            bits = base | self._virtual_pending_bits()
            if self._has_sgeip():
                bits |= MIP_SGEIP
            return bits
        return base & self._csr_read_raw("mideleg")

    def _read_imsic_csr(self, csr_name: str) -> int | None:
        """读取 IMSIC 间接访问 CSR; 非此类 CSR 返回 None."""
        if csr_name in ("miselect", "siselect", "vsiselect"):
            return self._read_imsic_select(csr_name)
        if csr_name in ("mireg", "sireg", "vsireg"):
            return self._read_imsic_reg(csr_name)
        if csr_name in ("mtopi", "stopi"):
            return self._imsic_read_topi(csr_name)
        if csr_name in ("mtopei", "stopei"):
            return self._read_imsic_topei(csr_name)
        if csr_name in _UNUSED_IMSIC_CSRS:
            return 0
        return None

    def _read_imsic_select(self, csr_name: str) -> int:
        """读取 miselect/siselect/vsiselect."""
        if csr_name == "miselect":
            return self._imsic_select_m
        if csr_name == "siselect":
            return self._imsic_select_s
        return mask32(self._csr_read_raw("vsiselect"))

    def _read_imsic_reg(self, csr_name: str) -> int:
        """读取 mireg/sireg/vsireg 指定的 IMSIC 寄存器."""
        if csr_name == "mireg":
            return self._imsic.csr_read(self.id, "M", self._imsic_select_m)
        if csr_name == "sireg":
            return self._imsic.csr_read(self.id, "S", self._imsic_select_s)
        if self._imsic is None:
            return 0
        guest_index = self._selected_guest_index()
        select = mask32(self._csr_read_raw("vsiselect"))
        return self._imsic.csr_read_guest(self.id, guest_index, select)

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

    def _write_csr_imsic(self, csr_name: str, val: int) -> bool:
        """处理 IMSIC 间接访问 CSR 的写入; 返回是否已处理."""
        if csr_name == "miselect":
            self._imsic_select_m = mask32(val)
            self._csr_write_raw(csr_name, self._imsic_select_m)
        elif csr_name == "siselect":
            self._imsic_select_s = mask32(val)
            self._csr_write_raw(csr_name, self._imsic_select_s)
        elif csr_name == "vsiselect":
            self._csr_write_raw(csr_name, mask32(val))
        elif csr_name == "mireg":
            self._imsic.csr_write(self.id, "M", self._imsic_select_m, val)
        elif csr_name == "sireg":
            self._imsic.csr_write(self.id, "S", self._imsic_select_s, val)
        elif csr_name == "vsireg":
            self._write_guest_imsic_reg(val)
        elif csr_name in ("stopei", "mtopei"):
            self._write_topei(csr_name, val)
        elif csr_name in ("stopi", "mtopi"):
            self._write_topi(csr_name, val)
        else:
            return False
        return True

    def _write_guest_imsic_reg(self, val: int) -> None:
        """写入 vsireg: 按 vsiselect 与 hstatus.VGEIN 写 guest file."""
        if self._imsic is None:
            return
        guest_index = self._selected_guest_index()
        select = mask32(self._csr_read_raw("vsiselect"))
        self._imsic.csr_write_guest(self.id, guest_index, select, val)

    def _write_hgeie(self, val: int) -> None:
        """写入 hgeie: 只保留有效 guest file 对应的位."""
        mask = self._imsic.guest_file_mask() if self._imsic is not None else 0
        self._csr_write_raw("hgeie", val & mask)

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

    def _read_mtopi(self) -> int:
        """
        Machine Top Interrupt (0xFB0).  Priority: MEI(11) > MSI(3) > MTI(7).

        Per AIA spec, mtopi returns the MAJOR identity.  ALL IMSIC M-file
        interrupts: external (IID >= 6) and the IPI (minor identity 1): are
        delivered via MEIP and reported as IID=11 (MEI); the actual minor
        identity is read from MTOPEI.
        """
        if self._imsic:
            topei = self._imsic.peek_topei(self.id, "M")
            if topei != 0:
                # All IMSIC M-file interrupts (IPI + external) -> MEI=11.
                # The IPI minor identity (1) is NOT a major identity: the
                # IMSIC delivers it via MEIP, and the minor identity is
                # revealed only via MTOPEI.
                prio = topei & 0xFF
                return (11 << 16) | prio
        if (self.mip_val & self.mie_val) & (1 << 3):
            val = (3 << 16) | 1
            # Clear MSIP: mirrors Rust compute_mtopi.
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
        interrupts: external (IID >= 6) and the IPI (minor identity 1): are
        delivered via SEIP and reported as IID=9 (SEI); the actual minor
        identity is read from STOPEI.
        """
        if self._imsic:
            topei = self._imsic.peek_topei(self.id, "S")
            if topei != 0:
                # All IMSIC S-file interrupts (IPI + external) -> SEI=9.
                # The IPI minor identity (1) is NOT a major identity: the
                # IMSIC delivers it via SEIP, and the minor identity is
                # revealed only via STOPEI.
                prio = topei & 0xFF
                return (9 << 16) | prio
        if (self.mip_val & self.mie_val) & (1 << 1):
            val = (1 << 16) | 1
            # Clear SSIP: mirrors Rust compute_stopi.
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

    @property
    def mip_val(self) -> int:
        """读取 mip CSR (中断挂起寄存器).

        位 9 读出的是软件位与外部中断线的或; 存储值只保存外部线的取值.
        """
        value = self.csrs["mip"].val | (self._software_seip << 9)
        if self._csr_read_raw("hgeie") and self._has_sgeip():
            value |= MIP_SGEIP
        return value | self._virtual_pending_bits()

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


__all__ = ["InterruptOps"]
