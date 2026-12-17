#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""地址翻译与取指校验的操作类.

MMUOps 由 MemoryAccessOps 组合, 方法以 hart 自身为接收者. 组合类须提供
内存后端、PMP 与总线访问判定; 翻译失败时经 TrapOps 的投递入口进入陷态.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING

from pyremu.basic_types.exceptions import (
    AccessFaultError,
    PageFaultError,
    PageWalkDeniedError,
)
from pyremu.core.priv_defs import (
    MSTATUS_MXR,
    MSTATUS_SUM,
    RiscvMode,
)
from pyremu.core.trap_def import TrapType
from pyremu.core.trap_handler import TrapOps
from pyremu.memory.consts import (
    PAGE_SIZE,
    PTE_A,
    PTE_D,
    PTE_R,
    PTE_U,
    PTE_W,
    PTE_X,
    SATP_MODE_BARE,
)
from pyremu.memory.mmu import PageWalkAccess, reject_ad_update, translate_va
from pyremu.memory.pmp import PmpAccessInfo
from pyremu.memory.tlb import TlbAttrs
from pyremu.utils.mask import mask16, mask64

if TYPE_CHECKING:
    from pyremu.memory.tlb import TLB


def _check_pte_perm(
    effective_mode: int,
    perm: int,
    mstatus: int,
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


class MMUOps(TrapOps):
    """地址翻译、TLB 维护与取指校验的操作类.

    组合类须提供内存后端、PMP 状态与 ``_is_device_addr``、
    ``_is_bus_access_denied``; 后两者由 MemoryAccessOps 提供.
    """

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

    def _is_ad_satisfied(
        self,
        perm: int,
        is_write: bool,
    ) -> bool:
        """缓存翻译保存的 A/D 是否满足本次访问; 声明 Svadu 时恒为真."""
        if self.ratified_hart_attrs.has_ext("svadu"):
            return True
        if not perm & PTE_A:
            return False
        return not is_write or bool(perm & PTE_D)

    def _page_access(
        self,
        is_write: bool,
    ) -> PageWalkAccess:
        """本次页表访问的属性与缺 A/D 时的处置.

        平台未声明 Svadu 时, 缺 A/D 的翻译按缺页处理, 硬件不写页表; 声明
        Svadu 时按默认策略置位缺失的位.
        """
        if self.ratified_hart_attrs.has_ext("svadu"):
            return PageWalkAccess(is_write=is_write)
        return PageWalkAccess(is_write=is_write, ad_update=reject_ad_update)

    def _deliver_page_walk_fault(
        self,
        va: int,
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
        is_write: bool,
        is_execute: bool,
    ) -> tuple[bool, int] | None:
        """在 dtlb 中查找 *va* 所属页, 未命中返回 None.

        命中时按本次访问重新校验 PTE 权限, 给出物理地址或翻译失败.
        平台未声明 Svadu 时还须复核条目保存的 A/D 位: 读访问建立的条目可能
        尚未置位 D 位, 写访问据此按缺页处理.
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
        if not self._is_ad_satisfied(perm, is_write=is_write):
            return False, 0
        offset = va & (PAGE_SIZE - 1)
        return True, mask64((ppn << 12) | offset)

    def _translate_page_walk(
        self,
        va: int,
        reader: Callable[[int, int], bytes],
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
                access=self._page_access(is_write=is_write),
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

        # MMIO 地址不可缓存: 跳过 TLB 插入
        # 设备寄存器读写有副作用, 缓存会导致重复读写时绕过设备
        if self._is_device_addr(pa):
            return True, pa

        # 将翻译结果插入 TLB 缓存, 存真实 PTE 权限, 命中路径方可复用
        # _check_pte_perm; 标记当前 hart 的 mdid, 供 mfence.did 按域刷新
        self.dtlb.insert(
            va >> 12,
            pa >> 12,
            perm=perm,
            attrs=TlbAttrs(
                level=0,
                mdid=self.mdid_val,
                asid=mask16(self.satp_val >> 44),
            ),
        )

        return True, pa

    def translate_addr(
        self,
        va: int,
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
            (success, pa): success=False 表示翻译失败或权限检查失败
            (调用方投递 trap).
        """
        if self.mmu_mode == SATP_MODE_BARE:
            return True, mask64(va)

        # M 模式 (无 MPRV 或 MPP=M) 与 D 模式绕过 MMU, 走 Bare 直通。
        # 例外: MPRV (mstatus bit 17): 置位且 MPP=S/U 时, M-mode loads/stores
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
            (success, pa): success=False 表示页表项无效或未挂载物理内存
            读取回调.
        """
        if self.mem_read_phy is None:
            return False, 0
        ok, pa, _perm = translate_va(va, self.satp_val, self.mem_read_phy)
        if not ok:
            return False, 0
        return True, mask64(pa)

    def _translate_cross_page(
        self,
        addr: int,
        size: int,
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
            (ok, pa, perm): perm 供调用方做 SUM 权限检查.
        """
        vpn = va >> 12
        _asid = (
            mask16(self.satp_val >> 44)
            if self.mmu_mode != SATP_MODE_BARE
            else 0
        )
        hit, ppn, perm = tlb.lookup(vpn, asid=_asid)
        if hit:
            # 取指不写页面, 只要求条目已满足 A 位.
            if not self._is_ad_satisfied(perm, is_write=False):
                self.deliver_trap(
                    TrapType.InstrPageFault, tval=va, is_interrupt=False
                )
                return False, 0, 0
            offset = va & (PAGE_SIZE - 1)
            pa = mask64((ppn << 12 | offset))
            return True, pa, perm

        # itlb miss: 执行页表遍历
        if self.mem_read_phy is None:
            self.deliver_trap(
                TrapType.InstrPageFault, tval=va, is_interrupt=False
            )
            return False, 0, 0

        satp = self.satp_val
        try:
            ok, pa, perm = translate_va(
                va,
                satp,
                self._page_walk_reader(),
                self._page_walk_writer(),
                access=self._page_access(is_write=False),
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
                attrs=TlbAttrs(
                    level=0,
                    mdid=self.mdid_val,
                    asid=_asid,
                ),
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
            # RISC-V §4.3.2 基础规则, 与 SUM 无关: 见 _check_pte_perm 的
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

        # PMP 检查: 所有模式均需通过, is_execute=True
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

        # PMA 检查: 取指按 32 位指令的宽度要求整个区间落在同一范围内
        if self._is_bus_access_denied(pa, 4, is_write=False):
            self.deliver_trap(
                TrapType.InstrAccessFault, tval=va, is_interrupt=False
            )
            return False, 0

        return True, pa
