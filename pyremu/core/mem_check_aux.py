#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""内存访问操作类 — VA->PA 翻译, CSR 权限校验, PMP/PMA 检查.

MemoryAccessOps 由 HartWithRegs 组合, 方法以 hart 自身为接收者.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING

from pyremu.basic_types.exceptions import (
    AccessFaultError,
    CsrAccessError,
    PageFaultError,
    PageWalkDeniedError,
)
from pyremu.core.priv_defs import (
    MSTATUS_MXR,
    MSTATUS_SUM,
    MSTATUS_TVM,
    RiscvMode,
)
from pyremu.core.registers import check_csr_access
from pyremu.core.trap_def import TrapType
from pyremu.core.trap_handler import mstatus_view, SSTATUS_MASK, TrapOps
from pyremu.memory.consts import (
    PAGE_SIZE,
    PTE_R,
    PTE_U,
    PTE_W,
    PTE_X,
    SATP_MODE_BARE,
)
from pyremu.memory.mmu import translate_va
from pyremu.memory.pmp import PmpAccessInfo
from pyremu.utils.mask import mask16, mask32, mask64

if TYPE_CHECKING:
    from pyremu.memory.pmp import Pmp
    from pyremu.memory.tlb import TLB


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


def _check_pte_perm(
    effective_mode: int,
    perm: int,
    mstatus: int,
    *,
    is_write: bool = False,
    is_execute: bool = False,
) -> bool:
    """验证 PTE 权限标志是否符合当前有效特权级和 mstatus 扩展.

    与 Rust 侧 ``check_pte_perm`` (translate.rs) 逐条对齐, 检查三个维度:

    - **U-bit**: U 模式只能访问 U=1 页; S 模式访问 U=1 页时, 数据访问
      需 SUM=1, 取指则永不许可 (RISC-V §4.3.2 基础规则, 与 SUM 无关).
    - **W 权限**: 写访问要求 PTE.R 且 PTE.W 同时置位 (R=0/W=1 为保留编码,
      但 Rust 侧强制 R&W, 此处保持一致).
    - **MXR** (bit 19): 读访问且 MXR=1 时, X=1 且 R=0 的页允许读取,
      仅影响数据 load, 不影响写或取指.

    Returns:
        True 若权限通过, False 否则.
    """
    pte_u = (perm & PTE_U) != 0
    pte_r = (perm & PTE_R) != 0
    pte_w = (perm & PTE_W) != 0
    pte_x = (perm & PTE_X) != 0

    if effective_mode == RiscvMode.U.value:
        if not pte_u:
            return False
    elif effective_mode == RiscvMode.S.value:
        # 取指从不许可从 U 页 (基础规则), 数据访问才看 SUM
        if pte_u and (is_execute or not (mstatus & MSTATUS_SUM)):
            return False

    if is_execute:
        return pte_x
    if is_write:
        return pte_r and pte_w
    # 读: MXR=1 时 X-only 页可读
    if not pte_r:
        return (mstatus & MSTATUS_MXR) != 0 and pte_x
    return True


class MemoryAccessOps(TrapOps):
    """内存访问、CSR 校验与地址翻译的操作类.

    地址翻译与访存检查在失败时投递陷态, 故依赖 TrapOps 的投递入口.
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

    def _effective_mode(self) -> int | None:
        """计算地址翻译的有效特权级 (镜像 Rust ``effective_mode``).

        Returns:
            有效特权级值 (U/S), 或 None 表示绕过 MMU 走 Bare 直通:
            - D 模式恒绕过 (同 M 模式)
            - M 模式 MPRV=0, 或 MPRV=1 但 MPP=M -> 绕过
            - M 模式 MPRV=1 且 MPP=S/U -> 返回 MPP (sbi_unpriv 系列 API 依赖)
            - 其余返回当前模式
        """
        if self.mode == RiscvMode.D:
            return None
        if self.mode == RiscvMode.M:
            mprv = (self.mstatus_val >> 17) & 1
            mpp = (self.mstatus_val >> 11) & 3
            if not mprv or mpp == RiscvMode.M.value:
                return None
            return mpp
        return self.mode.value

    def _page_walk_reader(self) -> Callable[[int, int], bytes]:
        """构造页表遍历使用的物理读回调, 每次读取先经 PMP 检查.

        hart 隐式读取页表页与显式访存受同一组 PMP 条目约束, 权限一律按读取判定,
        特权级与 mstatus 取本次遍历发生时的取值. 被拒绝时抛出
        PageWalkDeniedError, 由调用方按原访问的类型投递访问故障.
        """

        def read(pa: int, size: int) -> bytes:
            if not self._pmp.check(
                PmpAccessInfo(
                    pa=mask64(pa),
                    size=size,
                    mode_val=self.mode.value,
                    mstatus_val=self.mstatus_val,
                    pmpsplit=self.pmpsplit_val,
                    mdid=self.mdid_val,
                )
            ):
                raise PageWalkDeniedError
            return self.mem_read_phy(pa, size)

        return read

    def _page_walk_writer(self) -> Callable[[int, bytes], None]:
        """构造页表遍历置位 A 位与 D 位使用的物理写回调, 每次写入先经 PMP 检查.

        置位 A 位与 D 位是 hart 在遍历期间对页表页发起的物理写入, 与遍历读取受同
        一组 PMP 条目约束, 权限按写入判定. 被拒绝时抛出 PageWalkDeniedError,
        由调用方按原访问的类型投递访问故障.
        """

        def write(pa: int, data: bytes) -> None:
            if not self._pmp.check(
                PmpAccessInfo(
                    pa=mask64(pa),
                    size=len(data),
                    mode_val=self.mode.value,
                    mstatus_val=self.mstatus_val,
                    is_write=True,
                    pmpsplit=self.pmpsplit_val,
                    mdid=self.mdid_val,
                )
            ):
                raise PageWalkDeniedError
            self.mem_write_phy(pa, data)

        return write

    def _deliver_page_walk_fault(
        self,
        va: int,
        *,
        is_write: bool,
        is_execute: bool,
    ) -> None:
        """按原访问的类型投递访问故障, tval 取原访问的虚拟地址.

        页表遍历被 PMP 拒绝时, 规范规定故障的类型与 tval 取自原访问, 而不是
        被拒绝的页表页的物理地址: 取指为 InstrAccessFault, 读取为 LdAccessFault,
        写入为 StAccessFault.
        """
        if is_execute:
            trap = TrapType.InstrAccessFault
        elif is_write:
            trap = TrapType.StAccessFault
        else:
            trap = TrapType.LdAccessFault
        self.deliver_trap(trap, tval=va, is_interrupt=False)

    def _translate_tlb_hit(
        self,
        va: int,
        eff_mode: int,
        *,
        is_write: bool,
        is_execute: bool,
    ) -> tuple[bool, int] | None:
        """在 dtlb 中查找 *va* 所属页, 未命中返回 None.

        命中时按本次访问重新校验 PTE 权限, 给出物理地址或翻译失败.
        """
        asid = mask16(self.satp_val >> 44)
        hit, ppn, perm = self.dtlb.lookup(va >> 12, asid=asid)
        if not hit:
            return None
        if not _check_pte_perm(
            eff_mode,
            perm,
            self.mstatus_val,
            is_write=is_write,
            is_execute=is_execute,
        ):
            return False, 0
        offset = va & (PAGE_SIZE - 1)
        return True, mask64((ppn << 12) | offset)

    def _translate_page_walk(
        self,
        va: int,
        reader: Callable[[int, int], bytes],
        *,
        is_write: bool,
        is_execute: bool,
    ) -> tuple[bool, int]:
        """dtlb 未命中时遍历页表, 并按翻译结果决定是否插入 TLB.

        页表页被 PMP 拒绝时按原访问的类型投递访问故障, 并抛出 AccessFaultError
        供调用方结束本次访存.
        """
        eff_mode = self._effective_mode()
        if eff_mode is None:
            return False, 0

        try:
            ok, pa, perm = translate_va(
                va,
                self.satp_val,
                reader,
                self._page_walk_writer(),
                is_write=is_write,
            )
        except PageWalkDeniedError:
            self._deliver_page_walk_fault(
                va, is_write=is_write, is_execute=is_execute
            )
            raise AccessFaultError
        if not ok or not _check_pte_perm(
            eff_mode,
            perm,
            self.mstatus_val,
            is_write=is_write,
            is_execute=is_execute,
        ):
            return False, 0

        # MMIO 地址不可缓存 — 跳过 TLB 插入
        # 设备寄存器读写有副作用, 缓存会导致重复读写时绕过设备
        if self._is_device_addr(pa):
            return True, pa

        # 将翻译结果插入 TLB 缓存, 存真实 PTE 权限, 命中路径方可复用
        # _check_pte_perm; 标记当前 hart 的 mdid, 供 mfence.did 按域刷新
        self.dtlb.insert(
            va >> 12,
            pa >> 12,
            perm=perm,
            level=0,
            mdid=self.mdid_val,
            asid=mask16(self.satp_val >> 44),
        )

        return True, pa

    def translate_addr(
        self,
        va: int,
        *,
        is_write: bool = False,
        is_execute: bool = False,
        is_hart_access: bool = True,
    ) -> tuple[bool, int]:
        """完整地址翻译: TLB 查找 + 页表遍历 + SUM/MXR/U 权限检查.

        供 mem_read / mem_write / check_instruction_fetch 使用。

        MMIO 设备地址 (经 Bus.is_device_addr 判断) 不会插入 TLB,
        因为设备寄存器读写可能有副作用, 不能被缓存.

        参数 is_hart_access 为假时表示调用方是调试器的只读查询: 此时只做地址
        换算, 遍历的隐式读取不做 PMP 检查, 不投递陷阱, 不查 TLB, 也不判定页权限
        位.

        Returns:
            (success, pa) — success=False 表示翻译失败或权限检查失败
            (调用方投递 trap).
        """
        if self.mmu_mode == SATP_MODE_BARE:
            return True, mask64(va)

        # M 模式 (无 MPRV 或 MPP=M) 与 D 模式绕过 MMU, 走 Bare 直通。
        # 例外 — MPRV (mstatus bit 17): 置位且 MPP=S/U 时, M-mode loads/stores
        # 按 MPP 指示的特权级翻译与检查 (sbi_unpriv 系列 API 依赖).
        eff_mode = self._effective_mode()
        if eff_mode is None:
            return True, mask64(va)

        if not is_hart_access:
            return self._translate_for_debug(va)

        hit_result = self._translate_tlb_hit(
            va, eff_mode, is_write=is_write, is_execute=is_execute
        )
        if hit_result is not None:
            return hit_result

        return self._translate_page_walk(
            va,
            self._page_walk_reader(),
            is_write=is_write,
            is_execute=is_execute,
        )

    def _translate_for_debug(
        self,
        va: int,
    ) -> tuple[bool, int]:
        """调试器查询的地址换算: 遍历页表, 只要求页表项有效且为叶节点.

        不查 TLB, 也不写入 TLB: 结果只取决于当前页表. 不判定 PTE 的 U/R/W/X 位与
        mstatus 的 MXR、SUM, 使只带执行权限的页面与当前特权级不可访问的页面同样
        换算得出物理地址.

        Returns:
            (success, pa) — success=False 表示页表项无效或未挂载物理内存
            读取回调.
        """
        if self.mem_read_phy is None:
            return False, 0
        ok, pa, _perm = translate_va(va, self.satp_val, self.mem_read_phy)
        if not ok:
            return False, 0
        return True, mask64(pa)

    #  虚拟内存读写

    def _is_device_addr(
        self,
        pa: int,
    ) -> bool:
        """该物理地址落在设备内存范围; 未接总线时视为否."""
        return self._bus is not None and self._bus.is_device_addr(pa)

    def _is_bus_access_denied(
        self,
        pa: int,
        size: int,
        is_write: bool,
    ) -> bool:
        """总线拒绝该物理地址: 区间越过内存范围边界, 或写入引导只读存储器.

        引导只读存储器接受读取, 拒绝写入.
        """
        return self._bus is not None and (
            not self._bus.pma_check(pa, size)
            or (is_write and self._bus.is_rom_addr(pa))
        )

    def _translate_cross_page(
        self,
        addr: int,
        size: int,
        *,
        is_write: bool,
    ) -> list[tuple[int, int]]:
        """跨页访问: 将 [addr, addr+size) 拆为两页并逐页翻译 + PMP + PMA 检查.

        供 mem_read / mem_write 共用 (二者仅 is_write 与陷态类型不同)。
        任一页翻译失败投递 Ld/StPageFault, PMP/PMA 拒绝投递 Ld/StAccessFault 并
        抛异常。

        Returns:
            [(pa1, size1), (pa2, size2)] 供调用方拼接读取或分段写入.
        """
        page_fault = TrapType.StPageFault if is_write else TrapType.LdPageFault
        access_fault = (
            TrapType.StAccessFault if is_write else TrapType.LdAccessFault
        )

        page_end = (addr & ~0xFFF) + 0x1000
        first_size = page_end - addr
        second_size = size - first_size

        chunks: list[tuple[int, int]] = []
        for va, chunk_size in (
            (addr, first_size),
            (addr + first_size, second_size),
        ):
            ok, pa = self.translate_addr(
                va, is_write=is_write, is_execute=False
            )
            if not ok:
                self.deliver_trap(page_fault, tval=va, is_interrupt=False)
                raise PageFaultError
            if not self._pmp.check(
                PmpAccessInfo(
                    pa=pa,
                    size=chunk_size,
                    mode_val=self.mode.value,
                    mstatus_val=self.mstatus_val,
                    is_write=is_write,
                    pmpsplit=self.pmpsplit_val,
                    mdid=self.mdid_val,
                )
            ):
                self.deliver_trap(access_fault, tval=addr, is_interrupt=False)
                raise AccessFaultError
            if self._is_bus_access_denied(pa, chunk_size, is_write):
                self.deliver_trap(access_fault, tval=addr, is_interrupt=False)
                raise AccessFaultError
            chunks.append((pa, chunk_size))
        return chunks

    def mem_read(
        self,
        addr: int,
        size: int,
    ) -> bytes:
        """从虚拟地址 *addr* 读取 *size* 字节.

        经过路径: VA->PA (TLB/页表) -> PMP -> PMA -> 物理内存后端.
        未对齐的访问由物理内存后端按字节访问完成, 不投递陷态.

        可能触发的陷态:
        - LdPageFault: 页表翻译失败
        - LdAccessFault: PMP 拒绝 或 PMA 违例
        """
        if self.mem_read_phy is None:
            raise NotImplementedError(
                f"Memory read @ {addr:#018x} ({size} B): "
                f"no memory backend attached"
            )

        # 跨页边界检查: M/D 模式与 Bare 模式下 VA==PA, 无需拆分.
        # 仅 S/U 模式且 MMU 使能时 VA->PA 映射可能不连续.
        _mmu_active = (
            self.mode not in (RiscvMode.M, RiscvMode.D)
            and self.mmu_mode != SATP_MODE_BARE
        )
        page_end = (addr & ~0xFFF) + 0x1000
        if _mmu_active and size > 1 and addr + size > page_end:
            (pa1, first_size), (pa2, second_size) = self._translate_cross_page(
                addr, size, is_write=False
            )
            return self.mem_read_phy(pa1, first_size) + self.mem_read_phy(
                pa2, second_size
            )

        # 单页快速路径
        ok, pa = self.translate_addr(addr, is_write=False, is_execute=False)
        if not ok:
            self.deliver_trap(
                TrapType.LdPageFault, tval=addr, is_interrupt=False
            )
            raise PageFaultError

        # PMP 检查 — 物理内存保护 (对 M 模式且 MPRV=0 自动放行)
        if not self._pmp.check(
            PmpAccessInfo(
                pa=pa,
                size=size,
                mode_val=self.mode.value,
                mstatus_val=self.mstatus_val,
                is_write=False,
                pmpsplit=self.pmpsplit_val,
                mdid=self.mdid_val,
            )
        ):
            self.deliver_trap(
                TrapType.LdAccessFault, tval=addr, is_interrupt=False
            )
            raise AccessFaultError

        # PMA 检查 — 物理地址必须落在有效区域 (RAM 或已注册设备)
        if self._is_bus_access_denied(pa, size, is_write=False):
            self.deliver_trap(
                TrapType.LdAccessFault, tval=addr, is_interrupt=False
            )
            raise AccessFaultError

        return self.mem_read_phy(pa, size)

    def mem_write(
        self,
        addr: int,
        data: bytes,
    ) -> None:
        """向虚拟地址 *addr* 写入 *data*.

        经过路径: VA->PA (TLB/页表) -> PMP -> PMA -> 物理内存后端.
        未对齐的访问由物理内存后端按字节访问完成, 不投递陷态.

        可能触发的陷态:
        - StPageFault: 页表翻译失败
        - StAccessFault: PMP 拒绝 或 PMA 违例
        """
        if self.mem_write_phy is None:
            raise NotImplementedError(
                f"Memory write @ {addr:#018x} ({len(data)} B): "
                f"no memory backend attached"
            )

        size = len(data)

        # 跨页边界检查: M/D 模式与 Bare 模式下无需拆分.
        _mmu_active = (
            self.mode not in (RiscvMode.M, RiscvMode.D)
            and self.mmu_mode != SATP_MODE_BARE
        )
        page_end = (addr & ~0xFFF) + 0x1000
        if _mmu_active and size > 1 and addr + size > page_end:
            (pa1, first_size), (pa2, second_size) = self._translate_cross_page(
                addr, size, is_write=True
            )
            self.clear_all_reservations()
            self.mem_write_phy(pa1, data[:first_size])
            self.mem_write_phy(pa2, data[first_size:])
            return

        # 单页快速路径
        ok, pa = self.translate_addr(addr, is_write=True, is_execute=False)
        if not ok:
            self.deliver_trap(
                TrapType.StPageFault, tval=addr, is_interrupt=False
            )
            raise PageFaultError

        # PMP 检查
        if not self._pmp.check(
            PmpAccessInfo(
                pa=pa,
                size=size,
                mode_val=self.mode.value,
                mstatus_val=self.mstatus_val,
                is_write=True,
                pmpsplit=self.pmpsplit_val,
                mdid=self.mdid_val,
            )
        ):
            self.deliver_trap(
                TrapType.StAccessFault, tval=addr, is_interrupt=False
            )
            raise AccessFaultError

        # PMA 检查
        if self._is_bus_access_denied(pa, size, is_write=True):
            self.deliver_trap(
                TrapType.StAccessFault, tval=addr, is_interrupt=False
            )
            raise AccessFaultError

        # RISC-V 规范 §8.2: 任一 hart 的存储使全部 hart 的 LR/SC 预留失效.
        # 各 hart 交错执行时, 只清除本 hart 的预留会让另一个 hart 在 LR 之后、
        # SC 之前的存储不可见.
        self.clear_all_reservations()
        self.mem_write_phy(pa, data)

    #  取指地址翻译 (VA -> PA via itlb -> page walk)

    def _translate_instruction_addr(
        self,
        va: int,
        tlb: TLB,
    ) -> tuple[bool, int, int]:
        """通过 itlb 或页表遍历将取指虚拟地址翻译为物理地址.

        若翻译失败, 内部投递 InstrPageFault 陷态并返回 (False, 0, 0).

        与数据侧的 ``translate_addr`` 平行: 取指用 itlb, 读写用 dtlb.

        Returns:
            (ok, pa, perm) — perm 供调用方做 SUM 权限检查.
        """
        vpn = va >> 12
        _asid = (
            mask16(self.satp_val >> 44)
            if self.mmu_mode != SATP_MODE_BARE
            else 0
        )
        hit, ppn, perm = tlb.lookup(vpn, asid=_asid)
        if hit:
            offset = va & (PAGE_SIZE - 1)
            pa = mask64((ppn << 12 | offset))
            return True, pa, perm

        # itlb miss — 执行页表遍历
        if self.mem_read_phy is None:
            self.deliver_trap(
                TrapType.InstrPageFault, tval=va, is_interrupt=False
            )
            return False, 0, 0

        satp = self.satp_val
        try:
            ok, pa, perm = translate_va(
                va, satp, self._page_walk_reader(), self._page_walk_writer()
            )
        except PageWalkDeniedError:
            self._deliver_page_walk_fault(va, is_write=False, is_execute=True)
            return False, 0, 0
        if not ok:
            self.deliver_trap(
                TrapType.InstrPageFault, tval=va, is_interrupt=False
            )
            return False, 0, 0

        # 将翻译结果插入 itlb (标记当前 mdid, 供 mfence.did 按域刷新)
        new_vpn = va >> 12
        new_ppn = pa >> 12
        # 跳过 MMIO 地址的缓存 (与 dtlb 策略一致)
        if not self._is_device_addr(pa):
            tlb.insert(
                new_vpn,
                new_ppn,
                perm=perm,
                level=0,
                mdid=self.mdid_val,
                asid=_asid,
            )
        return True, pa, perm

    def check_instruction_fetch(
        self,
        va: int,
    ) -> tuple[bool, int]:
        """校验从虚拟地址 *va* 取指的合法性, 返回 (ok, pa).

        路径: VA -> PA (itlb 或页表遍历) -> PTE X/U 权限检查 -> PMP
        (is_execute=True).

        可能触发的陷态:
        - InstrPageFault: 页表翻译失败, 或 PTE.X=0, 或 S 模式取指于 U 页
        - InstrAccessFault: PMP 拒绝取指 (X=0 或未匹配)

        调用方在 ok=True 时使用返回的 pa 读取指令字节.
        """
        mode = self.mmu_mode
        # RISC-V 规范: M 模式取指始终走物理地址 (MPRV 不影响取指); D 模式同 M
        # 绕过 MMU.
        if mode == SATP_MODE_BARE or self.mode in (RiscvMode.M, RiscvMode.D):
            pa = mask64(va)
        else:
            ok, pa, perm = self._translate_instruction_addr(va, self.itlb)
            if not ok:
                return False, 0
            # PTE 权限: 取指要求 X=1; S 模式不得从 U=1 页取指
            # RISC-V §4.3.2 基础规则, 与 SUM 无关 — 见 _check_pte_perm 的
            # is_execute 分支.
            if not _check_pte_perm(
                self.mode.value,
                perm,
                self.mstatus_val,
                is_write=False,
                is_execute=True,
            ):
                self.deliver_trap(
                    TrapType.InstrPageFault, tval=va, is_interrupt=False
                )
                return False, 0

        # PMP 检查 — 所有模式均需通过, is_execute=True
        # RISC-V spec §3.1.6.3: 取指无视 MPRV, 始终用当前特权级.
        # 清除 MPRV 位确保 M 模式取指绕过 PMP (无需关心 MPP).
        # MPRV=0 for instruction fetch
        _fetch_mstatus = self.mstatus_val & ~(1 << 17)
        if not self._pmp.check(
            PmpAccessInfo(
                pa=pa,
                size=4,
                mode_val=self.mode.value,
                mstatus_val=_fetch_mstatus,
                is_execute=True,
                pmpsplit=self.pmpsplit_val,
                mdid=self.mdid_val,
            )
        ):
            self.deliver_trap(
                TrapType.InstrAccessFault, tval=va, is_interrupt=False
            )
            return False, 0

        # PMA 检查 — 取指按 32 位指令的宽度要求整个区间落在同一范围内
        if self._is_bus_access_denied(pa, 4, is_write=False):
            self.deliver_trap(
                TrapType.InstrAccessFault, tval=va, is_interrupt=False
            )
            return False, 0

        return True, pa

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

    @property
    def satp_val(self) -> int:
        """satp CSR: MODE(4) | ASID(16) | PPN(44)."""
        return self.csrs["satp"].val

    @satp_val.setter
    def satp_val(self, v: int) -> None:
        """
        写入 satp 时同步更新缓存的 MMU 模式.
        """
        v &= ~(0xFFFF << 44)
        self.csrs["satp"].val = mask64(v)
        # 必须无条件刷新: 两个不同 Sv39 页表之间切换时 MODE 不变,
        # 但 TLB 中 VPN 到 PPN 的旧映射已失效.
        self.itlb.flush_all()
        self.dtlb.flush_all()
        # 本次刷新发生在 Python 侧时, 加速执行引擎不会自行得知页表已更换;
        # 计入刷新计数, 使引擎在下一轮开始处把既有条目标为陈旧.
        self.note_tlb_flush()
        self._mmu_mode = (v >> 60) & 0xF

    @property
    def mmu_mode(self) -> int:
        """返回当前 MMU 翻译模式 (Bare=0, Sv39=8, Sv48=9).

        值由 satp_val setter 在每次写入 satp CSR 时同步更新.
        """
        return self._mmu_mode

    @property
    def satp_ppn(self) -> int:
        """返回 satp 中的根页表物理页号 (PPN)."""
        return self.satp_val & ((1 << 44) - 1)

    @property
    def mdid_val(self) -> int:
        return self._mdid_val

    @mdid_val.setter
    def mdid_val(self, v: int):
        val = mask64(v)
        self._mdid_val = val
        self.csrs["mdid"].val = val

    @property
    def pmp(self) -> Pmp:
        """本 hart 的物理内存保护检查器."""
        return self._pmp

    @property
    def pmpsplit_val(self) -> int:
        """读取 pmpsplit CSR — PMP 条目拆分点.

        PMP 条目 [0, split) 归 host (mdid==0) 使用,
        [split, N) 归飞地 (mdid!=0) 使用.
        值为 0 时全部条目归 host.
        """
        return self._pmpsplit_val

    @pmpsplit_val.setter
    def pmpsplit_val(self, v: int):
        val = mask64(v)
        self._pmpsplit_val = val
        self.csrs["pmpsplit"].val = val

    def set_reservation(self, addr: int, value: int = 0) -> None:
        """设置 LR 预留地址和加载值, 原子 load-reserved 成功时调用."""
        self._reservation_addr = addr
        self._reservation_valid = True
        self._reservation_value = value

    def clear_reservation(self) -> None:
        """清除本 hart 的 LR/SC 预留 (SC 失败或 trap 时调用)."""
        self._reservation_valid = False
        self._reservation_addr = 0
        self._reservation_value = 0

    def clear_all_reservations(self) -> None:
        """清除全部 hart 的 LR/SC 预留.

        受调试程序的一条存储指令使所有 hart 的预留失效. 各 hart 交错执行时,
        只清除执行存储的 hart 自身的预留, 会让另一个 hart 在 LR 之后、SC 之前
        的存储不可见, 其 SC 仍会成功.
        """
        for hart in self._all_harts or (self,):
            hart.clear_reservation()

    @property
    def reservation_valid(self) -> bool:
        return self._reservation_valid

    @property
    def reservation_addr(self) -> int:
        return self._reservation_addr
