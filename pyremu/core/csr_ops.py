#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""CSR 访问操作类: 合法性校验、读取与写入.

CsrOps 由 MemoryAccessOps 组合, 方法以 hart 自身为接收者. 带副作用的写入
依赖 TrapOps 提供的 sstatus、sie 与 sip 视图写入方法.
"""

from __future__ import annotations

from pyremu.basic_types import StrIntPair
from pyremu.basic_types.exceptions import (
    CsrAccessError,
    VirtualInstructionError,
)
from pyremu.configs_gen import PYREMU_H_EXT
from pyremu.core.interrupt_ops import InterruptOps
from pyremu.core.priv_defs import (
    HEDELEG_MASK,
    HIDELEG_MASK,
    HIE_MASK,
    HSTATUS_VSXL_64,
    HSTATUS_VTVM,
    HSTATUS_WRITABLE_MASK,
    HVIP_MASK,
    MIP_VSSIP,
    MSTATUS_FS,
    MSTATUS_SD,
    MSTATUS_SXL,
    MSTATUS_TVM,
    MSTATUS_UXL,
    RiscvMode,
    VSIP_SSIP,
    VSIP_TO_HVIP_SHIFT,
    VSIP_VALID_MASK,
)
from pyremu.core.registers import check_csr_access
from pyremu.core.trap_handler import (
    derive_sd,
    mstatus_view,
    SSTATUS_MASK,
    SSTATUS_WRITABLE_MASK,
)
from pyremu.utils.mask import mask32, mask64

_PMPADDR_BASE, _PMPCFG_BASE = 0x3B0, 0x3A0

# 未实现的调试触发 CSR: 访问合法, 读出 0, 写入被忽略.
_TRIGGER_CSR_NAMES = frozenset(
    {"tselect", "tdata1", "tdata2", "tdata3", "tinfo", "tcontrol"}
)

# Sstc 的 stimecmp 与 stimecmph; 平台未声明 sstc 时二者不存在.
_SSTC_CSR_ADDRS = frozenset({0x14D, 0x15D})

# 虚拟化模式下 S 级 CSR 访问映射到的 VS 级对应寄存器.
_VIRTUAL_SUPERVISOR_ALIASES: dict[str, str] = {
    "sstatus": "vsstatus",
    "sie": "vsie",
    "stvec": "vstvec",
    "sscratch": "vsscratch",
    "sepc": "vsepc",
    "scause": "vscause",
    "stval": "vstval",
    "sip": "vsip",
    "satp": "vsatp",
    "stimecmp": "vstimecmp",
    "stimecmph": "vstimecmph",
    "siselect": "vsiselect",
    "sireg": "vsireg",
    "sireg2": "vsireg2",
    "sireg3": "vsireg3",
    "sireg4": "vsireg4",
    "sireg5": "vsireg5",
    "sireg6": "vsireg6",
}

# 需要合成视图或按 WARL 约束读写的 H 扩展寄存器.
_HYPERVISOR_VIEW_CSRS = frozenset(
    {
        "hstatus",
        "hedeleg",
        "hideleg",
        "hie",
        "hip",
        "hvip",
        "vsie",
        "vsip",
    }
)

# 读取时取原始寄存器和掩码的对应表.
_H_READ_SOURCES: dict[str, StrIntPair] = {
    "hstatus": ("hstatus", HSTATUS_WRITABLE_MASK),
    "hedeleg": ("hedeleg", HEDELEG_MASK),
    "hideleg": ("hideleg", HIDELEG_MASK),
    "hie": ("hie", HIE_MASK),
    "hip": ("hvip", HVIP_MASK),
    "hvip": ("hvip", HVIP_MASK),
    "vsie": ("vsie", VSIP_VALID_MASK),
    "vsip": ("hvip", HVIP_MASK),
}

# 写入时只保留允许位并直接写回的 H 寄存器.
_H_WRITE_MASKS: dict[str, int] = {
    "hstatus": HSTATUS_WRITABLE_MASK,
    "hedeleg": HEDELEG_MASK,
    "hideleg": HIDELEG_MASK,
    "hie": HIE_MASK,
    "hvip": HVIP_MASK,
    "vsie": VSIP_VALID_MASK,
}
_COUNTER_LOW_BASE, _COUNTER_LOW_LAST = 0xC00, 0xC1F
_COUNTER_HIGH_BASE, _COUNTER_HIGH_LAST = 0xC80, 0xC9F


def _pmp_csr_valid(csr_addr: int, max_entries: int) -> bool:
    """
    验证 PMP CSR 地址是否在合法范围内.

    越界的 pmpaddr / pmpcfg 访问触发 IllInstr.
    """
    if _PMPADDR_BASE <= csr_addr <= 0x3EF:
        return csr_addr - _PMPADDR_BASE < max_entries
    if _PMPCFG_BASE <= csr_addr <= 0x3AF and (csr_addr & 1) == 0:
        group = (csr_addr - _PMPCFG_BASE) // 2
        return group * 8 < max_entries
    return True  # 非 PMP CSR


def _counter_enable_mask(csr_addr: int) -> int | None:
    """返回计数器 CSR 在 counteren 寄存器中对应的位; 非计数器 CSR 返回 None.

    0xC00-0xC1F 为 cycle / time / instret / hpmcounter3-31,
    0xC80-0xC9F 为它们的高半; 高半与低半共用同一位.
    """
    if _COUNTER_LOW_BASE <= csr_addr <= _COUNTER_LOW_LAST:
        return 1 << (csr_addr - _COUNTER_LOW_BASE)
    if _COUNTER_HIGH_BASE <= csr_addr <= _COUNTER_HIGH_LAST:
        return 1 << (csr_addr - _COUNTER_HIGH_BASE)
    return None


class CsrOps(InterruptOps):
    """CSR 访问校验、读取与写入的操作类.

    组合类须提供 ``pmp``、``satp_val`` 与 ``note_tlb_flush`` 等 hart 状态成员.
    """

    def _check_counter_enabled(self, csr_addr: int) -> None:
        """按 counteren 寄存器检查计数器 CSR 的可读性.

        S 模式由 mcounteren 的对应位决定; U 模式要求 mcounteren 与 scounteren
        的对应位同时置位. 违规时抛出 CsrAccessError, 由调用方转为 IllInstr.
        """
        bit = _counter_enable_mask(csr_addr)
        if bit is None:
            return
        mcounteren = self.csrs["mcounteren"].val
        if self.mode is RiscvMode.M:
            return
        if not (mcounteren & bit):
            raise CsrAccessError(csr_addr, "counteren")
        if self.is_virtual:
            hcounteren = self.csrs["hcounteren"].val
            if not (hcounteren & bit):
                raise VirtualInstructionError(csr_addr, "counteren")
            if self.mode is RiscvMode.U and not (
                self.csrs["scounteren"].val & bit
            ):
                raise VirtualInstructionError(csr_addr, "counteren")
            return
        if self.mode in (RiscvMode.S, RiscvMode.H):
            return
        if self.mode is RiscvMode.U and not (self.csrs["scounteren"].val & bit):
            raise CsrAccessError(csr_addr, "counteren")

    def validate_csr(
        self,
        csr_addr: int,
        is_write: bool = False,
    ) -> None:
        """验证 CSR 访问的合法性 (PMP 范围 + 扩展存在性 + 特权级 + 计数器使能).

        检查顺序:
        1. PMP CSR 地址范围, 越界时抛出 CsrAccessError
        2. 平台未声明 sstc 时, 访问 stimecmp 与 stimecmph 抛出 CsrAccessError
        3. 特权级与只读检查, 低特权访问高特权 CSR 或写入只读 CSR 时抛出
           CsrAccessError
        4. 计数器使能, counteren 未置位的计数器 CSR 抛出 CsrAccessError

        CsrAccessError 由调用方转为 IllInstr. 计数器 CSR 均为只读, 写入它们已在
        第 3 步被拒绝, 故第 4 步实际只作用于读.

        由 handle_sys 的各 CSR 指令 handler 在访问前调用.
        """
        # PMP CSR 范围检查
        if not _pmp_csr_valid(csr_addr, self.ratified_hart_attrs.pmp_entries):
            raise CsrAccessError(csr_addr, "pmp out of range")

        # Sstc 未声明时 stimecmp 与 stimecmph 不存在
        has_sstc = self.ratified_hart_attrs.has_ext("sstc")
        if (csr_addr & 0xFFF) in _SSTC_CSR_ADDRS and not has_sstc:
            raise CsrAccessError(csr_addr, "sstc not declared")

        # 浮点 CSR 在 FS=Off 时不可访问; 虚拟模式要求 host 与 vsstatus 均开启.
        if (csr_addr & 0xFFF) in (0x001, 0x002, 0x003):
            is_fs_on = bool(self.mstatus_val & MSTATUS_FS)
            if self.is_virtual:
                is_fs_on = is_fs_on and bool(
                    self.csrs["vsstatus"].val & MSTATUS_FS
                )
            if not is_fs_on:
                raise CsrAccessError(csr_addr, "fp off")

        # TVM/VTVM=1 时相应特权级访问 satp/hgatp 触发非法或虚拟指令.
        csr_id = csr_addr & 0xFFF
        if csr_id == 0x180 and self.is_virtual:
            hstatus = self._csr_read_raw("hstatus")
            if self.mode == RiscvMode.S and hstatus & HSTATUS_VTVM:
                raise VirtualInstructionError(csr_addr, "vtvm")
        if csr_id in (0x180, 0x680):
            if (
                not self.is_virtual
                and self.mode in (RiscvMode.S, RiscvMode.H)
                and self.mstatus_val & MSTATUS_TVM
            ):
                raise CsrAccessError(csr_addr, "tvm")

        # 虚拟模式下访问 HS 级 CSR 或超出 VU 权限的 CSR 触发虚拟指令异常.
        self._check_virtual_csr_privilege(csr_addr, is_write)

        # 特权级与只读检查
        check_csr_access(
            csr_addr,
            self.mode.value,
            is_write,
            has_h=self._has_h_ext(),
        )

        # 计数器使能检查
        self._check_counter_enabled(csr_addr)

    def _check_virtual_csr_privilege(
        self,
        csr_addr: int,
        is_write: bool,
    ) -> None:
        """虚拟模式下按有效特权级判断 CSR 访问; 违规时抛虚拟指令异常."""
        if not self.is_virtual:
            return
        csr_id = csr_addr & 0xFFF
        csr = self.csr_by_addr[csr_id]
        if csr is None or (
            not csr.implemented
            and not (self._has_h_ext() and csr.access.name.startswith("h_"))
        ):
            return
        csr_priv = (csr_id >> 8) & 0x3
        if csr_priv > 2:
            return
        if is_write and not csr.access.name.endswith("_rw"):
            raise CsrAccessError(csr_addr, "readonly")
        effective_priv = 1 if self.mode in (RiscvMode.S, RiscvMode.H) else 0
        if csr_priv > effective_priv:
            raise VirtualInstructionError(csr_addr, "virtual privilege")

    def _has_h_ext(self) -> bool:
        """当前 hart 是否启用 H 扩展."""
        return bool(
            PYREMU_H_EXT
            or self.ratified_hart_attrs.has_ext("h")
            or self.mode == RiscvMode.H
            or self.is_virtual
        )

    def _read_mideleg(self) -> int:
        """读取 mideleg; H 扩展启用时 bits 2,6,10,12 恒为 1."""
        value = self._csr_read_raw("mideleg")
        if self._has_h_ext():
            value |= HIE_MASK
        return value

    def _write_mideleg(self, val: int) -> None:
        """写入 mideleg; H 扩展启用时 bits 2,6,10,12 保持置位."""
        value = mask64(val)
        if self._has_h_ext():
            value |= HIE_MASK
        self._csr_write_raw("mideleg", value)

    def _resolve_csr_name(self, csr_name: str) -> str:
        """虚拟化模式下把 S 级 CSR 名称映射到对应的 VS 级寄存器."""
        if self.is_virtual:
            return _VIRTUAL_SUPERVISOR_ALIASES.get(csr_name, csr_name)
        return csr_name

    def _read_vsie(self) -> int:
        """vsie 视图: 原始存储位与 hideleg 委派位的 mie 投影取并."""
        raw = self._csr_read_raw("vsie") & VSIP_VALID_MASK
        hideleg = self._csr_read_raw("hideleg")
        alias = (self._csr_read_raw("mie") & hideleg) >> VSIP_TO_HVIP_SHIFT
        return (raw | alias) & VSIP_VALID_MASK

    def _write_vsie(self, val: int) -> None:
        """写入 vsie, 并把 hideleg 委派位同步到 mie."""
        masked = val & VSIP_VALID_MASK
        self._csr_write_raw("vsie", masked)
        alias_mask = (
            self._csr_read_raw("hideleg") >> VSIP_TO_HVIP_SHIFT
        ) & VSIP_VALID_MASK
        if alias_mask:
            old_mie = self._csr_read_raw("mie")
            new_mie = (old_mie & ~(alias_mask << VSIP_TO_HVIP_SHIFT)) | (
                (masked & alias_mask) << VSIP_TO_HVIP_SHIFT
            )
            self._csr_write_raw("mie", new_mie)

    def _read_hypervisor_csr(self, csr_name: str) -> int:
        """读取 H 扩展寄存器的规范视图."""
        if csr_name == "hip":
            return self._hypervisor_pending_bits()
        if csr_name == "mideleg":
            return self._read_mideleg()
        if csr_name == "hie":
            return (
                self._csr_read_raw("hie") | self._csr_read_raw("mie")
            ) & HIE_MASK
        if csr_name == "vsie":
            return self._read_vsie()
        if csr_name == "vsip":
            return self._virtual_pending_bits() >> VSIP_TO_HVIP_SHIFT
        source, mask = _H_READ_SOURCES[csr_name]
        raw = self._csr_read_raw(source) & mask
        return raw | HSTATUS_VSXL_64 if csr_name == "hstatus" else raw

    def _write_hypervisor_csr(self, csr_name: str, val: int) -> bool:
        """处理 H 扩展寄存器的 WARL 写入; 返回是否已处理."""
        if csr_name == "hie":
            masked = mask64(val) & HIE_MASK
            self._csr_write_raw("hie", masked)
            old_mie = self._csr_read_raw("mie")
            new_mie = (old_mie & ~HIE_MASK) | masked
            self._csr_write_raw("mie", new_mie)
            return True
        if csr_name == "vsie":
            self._write_vsie(val)
            return True
        mask = _H_WRITE_MASKS.get(csr_name)
        if mask is not None:
            self._csr_write_raw(csr_name, val & mask)
            return True
        return self._write_hypervisor_special_csr(csr_name, val)

    def _write_hypervisor_special_csr(self, csr_name: str, val: int) -> bool:
        """处理带视图或特殊掩码的 H 扩展寄存器写入."""
        if csr_name == "hip":
            return True
        if csr_name == "vstvec":
            if (val & 0b11) < 2:
                self._csr_write_raw("vstvec", val)
        elif csr_name == "vsip":
            self._write_vsip(val)
        elif csr_name == "vsstatus":
            self._write_vsstatus(val)
        elif csr_name == "vsepc":
            self._csr_write_raw("vsepc", self._xepc_warl(val))
        elif csr_name in ("vstimecmp", "vstimecmph"):
            self._csr_write_raw(csr_name, val)
        elif csr_name == "hgeie":
            self._write_hgeie(val)
        else:
            return False
        return True

    def _write_vsip(self, val: int) -> None:
        """写入 vsip: 只有 SSIP 位可写, 映射到 hvip.VSSIP."""
        hvip = self._csr_read_raw("hvip") & HVIP_MASK
        if val & VSIP_SSIP:
            hvip |= MIP_VSSIP
        else:
            hvip &= ~MIP_VSSIP
        self._csr_write_raw("hvip", hvip)

    def _write_vsstatus(self, val: int) -> None:
        """写入 vsstatus: 更新可写位并重算只读派生位."""
        raw = self._csr_read_raw("vsstatus")
        raw = (raw & ~SSTATUS_WRITABLE_MASK) | (val & SSTATUS_WRITABLE_MASK)
        raw = (raw & ~MSTATUS_SD) | derive_sd(raw)
        self._csr_write_raw("vsstatus", raw)

    def _require_csr(self, csr_name: str) -> None:
        """检查 CSR 名称存在, 不存在时抛出 ValueError."""
        if csr_name in self.csrs:
            return
        raise ValueError(f"{csr_name!r} not found in hart {self.id}")

    def _csr_read_raw(self, csr_name: str) -> int:
        """读取 CSR 的存储值, 不检查特权级, 不合成 sstatus/sie/sip 视图."""
        self._require_csr(csr_name)
        return self.csrs[csr_name].val

    def read_csr(self, csr_id: int) -> int:
        csr = self.csr_by_addr[csr_id & 0xFFF]
        if csr is None:
            return -1
        csr_name = self._resolve_csr_name(csr.name)
        special = self._read_special_csr(csr_name)
        if special is not None:
            return special
        return self.csrs[csr_name].val

    def _read_scalar_csr(self, csr_name: str) -> int | None:
        """读取浮点与时间 CSRs 的合成视图; 其余返回 None."""
        if csr_name == "fflags":
            return self._csr_read_raw("fcsr") & 0x1F
        if csr_name == "frm":
            return (self._csr_read_raw("fcsr") >> 5) & 0x7
        if csr_name == "fcsr":
            return self._csr_read_raw("fcsr") & 0xFF
        if csr_name in ("time", "timeh") and self._interrupt_ctrl is not None:
            return self._read_time_csr(csr_name)
        if csr_name in _TRIGGER_CSR_NAMES:
            return 0
        return None

    def _read_special_csr(self, csr_name: str) -> int | None:
        """返回需要合成视图的 CSR 值; 普通寄存器返回 None."""
        scalar = self._read_scalar_csr(csr_name)
        if scalar is not None:
            return scalar
        if csr_name in ("mstatus", "sstatus", "vsstatus"):
            raw_name = "vsstatus" if csr_name == "vsstatus" else "mstatus"
            view = mstatus_view(self._csr_read_raw(raw_name))
            return view & SSTATUS_MASK if csr_name != "mstatus" else view
        if csr_name in _HYPERVISOR_VIEW_CSRS or csr_name == "mideleg":
            return self._read_hypervisor_csr(csr_name)
        if csr_name in (
            "mip",
            "sie",
            "sip",
            "vsie",
            "vsip",
            "hgeip",
            "hgeie",
        ):
            return self._read_ip_csr(csr_name)
        if self._imsic is not None:
            return self._read_imsic_csr(csr_name)
        return None

    def _read_time_csr(self, csr_name: str) -> int:
        """读取 time/timeh: 取 CLINT mtime 加虚拟偏移, timeh 取高 32 位."""
        mtime = self._interrupt_ctrl.get_mtime()
        if self.is_virtual:
            mtime = mask64(mtime + self._csr_read_raw("htimedelta"))
        return mtime if csr_name == "time" else mask32(mtime >> 32)

    def _csr_write_raw(self, csr_name: str, val: int) -> None:
        """写入 CSR 的存储值, 不检查特权级, 不触发 property setter 的副作用."""
        self._require_csr(csr_name)
        self.csrs[csr_name].val = mask64(val)

    def write_csr(self, csr_id: int, val: int, write_mask: int | None = None):
        """写入 CSR; write_mask 为指令实际改写的位, None 表示全部位."""
        csr = self.csr_by_addr[csr_id & 0xFFF]
        if csr is None:
            return
        csr_name = self._resolve_csr_name(csr.name)
        if (
            self._write_csr_side_effect(csr_name, val, write_mask)
            or self._imsic is not None
            and self._write_csr_imsic(csr_name, val)
        ):
            return
        self._csr_write_raw(csr_name, val)

    def _write_csr_side_effect(
        self, csr_name: str, val: int, write_mask: int | None = None
    ) -> bool:
        """处理带副作用的 CSR 写入; 返回是否已处理."""
        if csr_name == "satp":
            self.satp_val = val
            # satp 改写使投递到物理地址的映射全部改变, 加速执行引擎内既有的翻译
            # 条目随之作废. 计入刷新计数, 由引擎在下一轮开始处比较.
            self.note_tlb_flush()
        elif csr_name in ("vsatp", "hgatp"):
            self._write_guest_atp(csr_name, val)
        elif csr_name in ("mdid", "pmpsplit"):
            self._write_domain_csr(csr_name, val)
        elif csr_name.startswith(("pmpcfg", "pmpaddr")):
            self._write_pmp_csr(csr_name, val)
        elif csr_name == "stimecmp":
            self._csr_write_raw(csr_name, val)
            self._eval_stip(val)
        elif csr_name == "stimecmph":
            self._write_stimecmph(csr_name, val)
        elif csr_name == "sstatus":
            self._write_sstatus(val)
        elif csr_name == "sie":
            self._write_sie(val)
        elif csr_name == "mip":
            self._write_mip(val, write_mask)
        elif csr_name in ("mideleg", "sip", "fflags", "frm", "fcsr") or (
            csr_name in _TRIGGER_CSR_NAMES
        ):
            self._write_misc_csr(csr_name, val)
        elif self._write_hypervisor_csr(csr_name, val):
            pass
        else:
            return self._write_warl_csr(csr_name, val)
        return True

    def _write_misc_csr(self, csr_name: str, val: int) -> None:
        if csr_name == "mideleg":
            self._write_mideleg(val)
        elif csr_name == "sip":
            self._write_sip(val)
        elif csr_name not in _TRIGGER_CSR_NAMES:
            self._write_fp_csr(csr_name, val)

    def _write_fp_csr(self, csr_name: str, val: int) -> None:
        """写入浮点 CSR, 同步 fflags/frm 视图并把 FS 置为 Dirty."""
        fcsr = self._csr_read_raw("fcsr") & 0xFF
        if csr_name == "fflags":
            fcsr = (fcsr & ~0x1F) | (val & 0x1F)
        elif csr_name == "frm":
            fcsr = (fcsr & ~0xE0) | ((val & 0x7) << 5)
        else:
            fcsr = val & 0xFF
        self._csr_write_raw("fcsr", fcsr)
        self._csr_write_raw("fflags", fcsr & 0x1F)
        self._csr_write_raw("frm", (fcsr >> 5) & 0x7)
        if self.is_virtual:
            vsstatus = self._csr_read_raw("vsstatus") | MSTATUS_FS
            self._csr_write_raw("vsstatus", vsstatus)
        self.mstatus_val = self.mstatus_val | MSTATUS_FS | MSTATUS_SD

    def _write_domain_csr(self, csr_name: str, val: int) -> None:
        if csr_name == "mdid":
            self.mdid_val = val
        else:
            self.pmpsplit_val = val

    def _write_guest_atp(self, csr_name: str, val: int) -> None:
        """写入 vsatp 或 hgatp 并刷新两级翻译使用的 TLB."""
        if csr_name == "vsatp":
            self.vsatp_val = val
        else:
            self.hgatp_val = val

    def _write_pmp_csr(self, csr_name: str, val: int) -> None:
        """PMP CSR 写入: 锁定条目拒绝写入, 其余同步到其他 hart 并标记缓存
        失效."""
        if csr_name.startswith("pmpcfg"):
            cfg_reg = int(csr_name[len("pmpcfg") :])
            is_locked = self._pmp.is_cfg_group_locked(cfg_reg)
        else:
            entry_idx = int(csr_name[len("pmpaddr") :])
            is_locked = self._pmp.is_addr_locked(entry_idx)
        if is_locked:
            return
        self._csr_write_raw(csr_name, val)
        self._pmp.invalidate_cache()
        for h in self._all_harts or ():
            if h is self:
                continue
            h._csr_write_raw(csr_name, val)
            h._pmp.invalidate_cache()

    def _write_warl_csr(self, csr_name: str, val: int) -> bool:
        """写入带 WARL 约束或只读派生位的 CSR; 返回是否已处理."""
        if csr_name == "mstatus":
            self._write_mstatus(val)
        elif csr_name == "minstret":
            self._write_minstret(val)
        elif csr_name == "misa":
            # misa 为 WARL, 写入被忽略
            pass
        elif csr_name in ("mepc", "sepc"):
            masked = self._xepc_warl(val)
            self._csr_write_raw(csr_name, masked)
        elif csr_name in ("mtvec", "stvec"):
            # MODE 只有 0 (direct) 与 1 (vectored) 两种编码,
            # 保留编码的写入被忽略
            if (val & 0b11) < 2:
                self._csr_write_raw(csr_name, val)
        else:
            return False
        return True

    def _write_minstret(self, val: int) -> None:
        """写入 minstret 并抑制该指令的计数增量."""
        value = mask64(val)
        self._csr_write_raw("minstret", value)
        self._csr_write_raw("instret", value)
        self._instret_suppress = True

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
        """写入 mstatus: SD、UXL 与 SXL 为只读派生位, 写入被忽略."""
        mstatus = val & ~(MSTATUS_SD | MSTATUS_UXL | MSTATUS_SXL)
        self._csr_write_raw("mstatus", mstatus | derive_sd(mstatus))

    def _write_sstatus(self, val: int) -> None:
        """写入 sstatus: 仅更新 mstatus 中 sstatus 可见且可写的位."""
        mstatus = self._csr_read_raw("mstatus")
        mstatus = (mstatus & ~SSTATUS_WRITABLE_MASK) | (
            val & SSTATUS_WRITABLE_MASK
        )
        mstatus = (mstatus & ~MSTATUS_SD) | derive_sd(mstatus)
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
