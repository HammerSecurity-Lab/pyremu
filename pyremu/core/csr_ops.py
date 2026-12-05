#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""CSR 访问操作类 — 合法性校验、读取与写入.

CsrOps 由 MemoryAccessOps 组合, 方法以 hart 自身为接收者. 带副作用的写入
依赖 TrapOps 提供的 sstatus、sie 与 sip 视图写入方法.
"""

from __future__ import annotations

from pyremu.basic_types.exceptions import CsrAccessError
from pyremu.core.priv_defs import MSTATUS_TVM, RiscvMode
from pyremu.core.registers import check_csr_access
from pyremu.core.trap_handler import mstatus_view, SSTATUS_MASK, TrapOps
from pyremu.utils.mask import mask32, mask64

_PMPADDR_BASE, _PMPCFG_BASE = 0x3B0, 0x3A0

# Sstc 的 stimecmp 与 stimecmph; 平台未声明 sstc 时二者不存在.
_SSTC_CSR_ADDRS = frozenset({0x14D, 0x15D})


#  PMP CSR 地址范围验证


def _pmp_csr_valid(csr_addr: int, max_entries: int) -> bool:
    """验证 PMP CSR 地址是否在合法范围内 (基于 hart 的条目数).

    越界的 pmpaddr / pmpcfg 访问触发 IllInstr.
    """
    if _PMPADDR_BASE <= csr_addr <= 0x3EF:
        return csr_addr - _PMPADDR_BASE < max_entries
    if _PMPCFG_BASE <= csr_addr <= 0x3AF and (csr_addr & 1) == 0:
        group = (csr_addr - _PMPCFG_BASE) // 2
        return group * 8 < max_entries
    return True  # 非 PMP CSR


#  CSR 访问校验


_COUNTER_LOW_BASE, _COUNTER_LOW_LAST = 0xC00, 0xC1F
_COUNTER_HIGH_BASE, _COUNTER_HIGH_LAST = 0xC80, 0xC9F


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


class CsrOps(TrapOps):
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
        if self.mode is RiscvMode.S:
            allowed = bool(self.csrs["mcounteren"].val & bit)
        elif self.mode is RiscvMode.U:
            allowed = bool(
                (self.csrs["mcounteren"].val & bit)
                and (self.csrs["scounteren"].val & bit)
            )
        else:
            return
        if not allowed:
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

        # mstatus.TVM=1 时 S 模式访问 satp 触发非法指令
        if (
            (csr_addr & 0xFFF) == 0x180
            and self.mode == RiscvMode.S
            and self.mstatus_val & MSTATUS_TVM
        ):
            raise CsrAccessError(csr_addr, "tvm")

        # 特权级与只读检查
        check_csr_access(csr_addr, self.mode.value, is_write)

        # 计数器使能检查
        self._check_counter_enabled(csr_addr)

    def _require_csr(self, csr_name: str) -> None:
        """检查 CSR 名称存在, 不存在时抛出 ValueError."""
        if csr_name not in self.csrs:
            raise ValueError(f"{csr_name!r} not found in hart {self.id}")

    def _csr_read_raw(self, csr_name: str) -> int:
        """读取 CSR 的存储值, 不检查特权级, 不合成 sstatus/sie/sip 视图."""
        self._require_csr(csr_name)
        return self.csrs[csr_name].val

    def read_csr(self, csr_id: int) -> int:
        csr = self.csr_by_addr[csr_id & 0xFFF]
        if csr is None:
            return -1
        csr_name = csr.name
        # 硬件计数器 — 从 CLINT 动态读取
        # RISC-V 规范: time / timeh 是内存映射 CLINT mtime 的只读 CSR 镜像
        if csr_name in ("time", "timeh") and self._interrupt_ctrl:
            return self._read_time_csr(csr_name)
        # mstatus 的 SD 与 UXL 为只读派生位, 读出时按当前状态算出;
        # sstatus 是 mstatus 的受限视图
        if csr_name in ("mstatus", "sstatus"):
            view = mstatus_view(self._csr_read_raw("mstatus"))
            return view & SSTATUS_MASK if csr_name == "sstatus" else view
        if csr_name in ("mip", "sie", "sip"):
            return self._read_ip_csr(csr_name)
        # AIA IMSIC CSRs — indirect register access via miselect/mireg
        if self._imsic is not None:
            val = self._read_imsic_csr(csr_name)
            if val is not None:
                return val
        return csr.val

    def _read_time_csr(self, csr_name: str) -> int:
        """读取 time/timeh: 取 CLINT mtime, timeh 取高 32 位."""
        mtime = self._interrupt_ctrl.get_mtime()
        return mtime if csr_name == "time" else mask32(mtime >> 32)

    def _csr_write_raw(self, csr_name: str, val: int) -> None:
        """写入 CSR 的存储值, 不检查特权级, 不触发 property setter 的副作用."""
        self._require_csr(csr_name)
        self.csrs[csr_name].val = mask64(val)

    def write_csr(
        self, csr_id: int, val: int, *, write_mask: int | None = None
    ):
        """写入 CSR; write_mask 为指令实际改写的位, None 表示全部位."""
        csr = self.csr_by_addr[csr_id & 0xFFF]
        if csr is None:
            return
        if self._write_csr_side_effect(csr.name, val, write_mask):
            return
        if self._imsic is not None and self._write_csr_imsic(csr.name, val):
            return
        self._csr_write_raw(csr.name, val)

    def _write_csr_side_effect(
        self, csr_name: str, val: int, write_mask: int | None = None
    ) -> bool:
        """处理带副作用的 CSR 写入; 返回是否已处理."""
        if csr_name == "satp":
            self.satp_val = val
            # satp 改写使投递到物理地址的映射全部改变, 加速执行引擎内既有的翻译
            # 条目随之作废. 计入刷新计数, 由引擎在下一轮开始处比较.
            self.note_tlb_flush()
        elif csr_name == "mdid":
            self.mdid_val = val
        elif csr_name == "pmpsplit":
            self.pmpsplit_val = val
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
        elif csr_name == "sip":
            self._write_sip(val)
        else:
            return self._write_warl_csr(csr_name, val)
        return True

    def _write_pmp_csr(self, csr_name: str, val: int) -> None:
        """PMP CSR 写入: 锁定条目拒绝写入, 其余同步到其他 hart 并标记缓存
        失效."""
        if csr_name.startswith("pmpcfg"):
            cfg_reg = int(csr_name[len("pmpcfg") :])
            is_locked = self._pmp.is_cfg_group_locked(cfg_reg)
        else:
            entry_idx = int(csr_name[len("pmpaddr") :])
            is_locked = self._pmp.is_entry_locked(entry_idx)
        if is_locked:
            return
        self._csr_write_raw(csr_name, val)
        self._pmp.invalidate_cache()
        for h in self._all_harts or ():
            if h is not self:
                h._csr_write_raw(csr_name, val)
                h._pmp.invalidate_cache()
