#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""内存访问操作类: 数据读写与 PMP/PMA 检查.

地址翻译与 CSR 操作分别由 MMUOps 与 CsrOps 提供; 本类负责数据访存、
跨页访问的字节搬运、PMP 与 PMA 判定以及 LR/SC 预留. 方法以 hart 自身为接收者.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyremu.basic_types.exceptions import AccessFaultError, PageFaultError
from pyremu.core.csr_ops import CsrOps
from pyremu.core.mmu_ops import MMUOps
from pyremu.core.priv_defs import RiscvMode
from pyremu.core.trap_def import TrapType
from pyremu.memory.consts import SATP_MODE_BARE
from pyremu.memory.pmp import PmpAccessInfo
from pyremu.utils.mask import mask64

if TYPE_CHECKING:
    from pyremu.memory.pmp import Pmp


class MemoryAccessOps(MMUOps, CsrOps):
    """数据访存、PMP/PMA 检查与 LR/SC 预留的操作类.

    组合 MMUOps 与 CsrOps, 并提供两者依赖的内存后端、总线判定与
    hart 状态成员.
    """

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
