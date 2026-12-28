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

from pyremu.basic_types import AddrRange, IntPair
from pyremu.basic_types.exceptions import (
    AccessFaultError,
    MemoryAccessError,
    PageFaultError,
)
from pyremu.core.csr_ops import CsrOps
from pyremu.core.mmu_ops import MMUOps
from pyremu.core.priv_defs import RiscvMode
from pyremu.core.trap_def import TrapInfo, TrapType
from pyremu.memory.pmp import PmpAccessInfo
from pyremu.utils.mask import mask64

if TYPE_CHECKING:
    from pyremu.memory.pmp import Pmp


class MemoryAccessOps(MMUOps, CsrOps):
    """数据访存、PMP/PMA 检查与 LR/SC 预留的操作类.

    组合 MMUOps 与 CsrOps, 并提供两者依赖的内存后端、总线判定与
    hart 状态成员.
    """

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

    def _translate_or_fault(
        self,
        va: int,
        is_write: bool,
        error: type[MemoryAccessError],
    ) -> int:
        """翻译虚拟地址; 失败时投递 Ld/StPageFault 并抛出 *error*."""
        ok, pa = self.translate_addr(va, is_write=is_write, is_execute=False)
        if ok:
            return pa
        self._deliver_data_fault(va, is_write)
        raise error

    def _check_access(
        self,
        access: AddrRange,
        is_write: bool,
        tval: int,
        error: type[MemoryAccessError],
    ) -> None:
        """检查 PMP 与 PMA; 拒绝时投递 Ld/StAccessFault 并抛出 *error*."""
        if self._pmp.check(
            PmpAccessInfo(
                pa=access.base_addr,
                size=access.size,
                mode_val=self.mode.value,
                mstatus_val=self.mstatus_val,
                is_write=is_write,
                pmpsplit=self.pmpsplit_val,
                mdid=self.mdid_val,
            )
        ) and not self._is_bus_access_denied(
            access.base_addr, access.size, is_write
        ):
            return
        access_fault = (
            TrapType.StAccessFault if is_write else TrapType.LdAccessFault
        )
        self.deliver_trap(access_fault, tval=tval)
        raise error

    def _translate_cross_page(
        self,
        addr: int,
        size: int,
        is_write: bool,
    ) -> list[AddrRange]:
        """跨页访问: 将 [addr, addr+size) 拆为两页并逐页翻译 + PMP + PMA 检查.

        供 mem_read / mem_write 共用 (二者仅 is_write 与陷态类型不同)。
        任一页翻译失败投递 Ld/StPageFault, PMP/PMA 拒绝投递 Ld/StAccessFault 并
        抛异常。

        Returns:
            两段物理地址区间, 供调用方拼接读取或分段写入.
        """
        page_end = (addr & ~0xFFF) + 0x1000
        first_size = page_end - addr
        second_size = size - first_size

        chunks: list[AddrRange] = []
        for va, chunk_size in (
            (addr, first_size),
            (addr + first_size, second_size),
        ):
            pa = self._translate_or_fault(
                va, is_write=is_write, error=PageFaultError
            )
            chunk = AddrRange(pa, chunk_size)
            self._check_access(
                chunk,
                is_write=is_write,
                tval=addr,
                error=AccessFaultError,
            )
            chunks.append(chunk)
        return chunks

    def _hlsv_check_physical(
        self,
        pa: int,
        size: int,
        is_write: bool,
        is_execute: bool,
    ) -> bool:
        """按 hstatus.SPVP 给出的有效特权级检查 PMP 与 PMA."""
        eff_mode, status = self._hlsv_status()
        info = PmpAccessInfo(
            pa=mask64(pa),
            size=size,
            mode_val=eff_mode,
            mstatus_val=status,
            is_write=is_write,
            is_execute=is_execute,
            pmpsplit=self.pmpsplit_val,
            mdid=self.mdid_val,
        )
        return self._pmp.check(info) and not self._is_bus_access_denied(
            pa, size, is_write
        )

    @staticmethod
    def _split_access(
        addr: int,
        size: int,
    ) -> list[IntPair]:
        """按页边界拆分访存区间, 返回 [(va, 长度), ...]."""
        page_end = (addr & ~0xFFF) + 0x1000
        if size <= 1 or addr + size <= page_end:
            return [(addr, size)]
        first = page_end - addr
        return [(addr, first), (addr + first, size - first)]

    def hlsv_read(
        self,
        addr: int,
        size: int,
        is_execute: bool = False,
    ) -> bytes:
        """HLV/HLVX 的 guest 地址读取; 经两阶段翻译与 SPVP 权限检查."""
        if self.mem_read_phy is None:
            raise NotImplementedError(
                f"Memory read @ {addr:#018x} ({size} B): "
                f"no memory backend attached"
            )
        chunks: list[AddrRange] = []
        for va, chunk_size in self._split_access(addr, size):
            ok, pa = self.translate_hlsv_addr(
                va,
                is_write=False,
                is_execute=is_execute,
            )
            if not ok:
                self._deliver_data_fault(va, False)
                raise PageFaultError
            if not self._hlsv_check_physical(
                pa,
                chunk_size,
                is_write=False,
                is_execute=is_execute,
            ):
                trap = (
                    TrapType.InstrAccessFault
                    if is_execute
                    else TrapType.LdAccessFault
                )
                self.deliver_trap(
                    trap,
                    tval=va,
                    info=TrapInfo(is_gva=True),
                )
                raise AccessFaultError
            chunks.append(AddrRange(pa, chunk_size))
        return b"".join(
            self.mem_read_phy(chunk.base_addr, chunk.size) for chunk in chunks
        )

    def hlsv_write(
        self,
        addr: int,
        data: bytes,
    ) -> None:
        """HSV 的 guest 地址写入; 经两阶段翻译与 SPVP 权限检查."""
        if self.mem_write_phy is None:
            raise NotImplementedError(
                f"Memory write @ {addr:#018x} ({len(data)} B): "
                f"no memory backend attached"
            )
        chunks: list[AddrRange] = []
        for va, chunk_size in self._split_access(addr, len(data)):
            ok, pa = self.translate_hlsv_addr(
                va,
                is_write=True,
                is_execute=False,
            )
            if not ok:
                self._deliver_data_fault(va, True)
                raise PageFaultError
            if not self._hlsv_check_physical(
                pa,
                chunk_size,
                is_write=True,
                is_execute=False,
            ):
                self.deliver_trap(
                    TrapType.StAccessFault,
                    tval=va,
                    info=TrapInfo(is_gva=True),
                )
                raise AccessFaultError
            chunks.append(AddrRange(pa, chunk_size))
        self.clear_all_reservations()
        offset = 0
        for chunk in chunks:
            self.mem_write_phy(
                chunk.base_addr,
                data[offset : offset + chunk.size],
            )
            offset += chunk.size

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

        _mmu_active = (
            self.mode not in (RiscvMode.M, RiscvMode.D)
            and self._translation_active()
        )
        page_end = (addr & ~0xFFF) + 0x1000
        if _mmu_active and size > 1 and addr + size > page_end:
            chunks = self._translate_cross_page(addr, size, is_write=False)
            return b"".join(
                self.mem_read_phy(chunk.base_addr, chunk.size)
                for chunk in chunks
            )

        # 单页快速路径
        pa = self._translate_or_fault(
            addr, is_write=False, error=PageFaultError
        )
        self._check_access(
            AddrRange(pa, size),
            is_write=False,
            tval=addr,
            error=AccessFaultError,
        )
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
            and self._translation_active()
        )
        page_end = (addr & ~0xFFF) + 0x1000
        if _mmu_active and size > 1 and addr + size > page_end:
            chunks = self._translate_cross_page(addr, size, is_write=True)
            self.clear_all_reservations()
            offset = 0
            for chunk in chunks:
                self.mem_write_phy(
                    chunk.base_addr, data[offset : offset + chunk.size]
                )
                offset += chunk.size
            return

        # 单页快速路径
        pa = self._translate_or_fault(addr, is_write=True, error=PageFaultError)
        self._check_access(
            AddrRange(pa, size),
            is_write=True,
            tval=addr,
            error=AccessFaultError,
        )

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
    def vsatp_val(self) -> int:
        """vsatp CSR: VS-stage 翻译的 MODE | ASID | PPN."""
        return self.csrs["vsatp"].val

    @vsatp_val.setter
    def vsatp_val(self, v: int) -> None:
        self.csrs["vsatp"].val = mask64(v)
        self.itlb.flush_all()
        self.dtlb.flush_all()
        self.note_tlb_flush()

    @property
    def hgatp_val(self) -> int:
        """hgatp CSR: G-stage 翻译的 MODE | VMID | PPN."""
        return self.csrs["hgatp"].val

    @hgatp_val.setter
    def hgatp_val(self, v: int) -> None:
        # 保留位 [59:58] 与 VMID 高位的未实现部分不保存.
        mask = (0xF << 60) | (0x3FFF << 44) | ((1 << 44) - 1)
        self.csrs["hgatp"].val = mask64(v) & mask
        self.itlb.flush_all()
        self.dtlb.flush_all()
        self.note_tlb_flush()

    @property
    def vsatp_ppn(self) -> int:
        return self.vsatp_val & ((1 << 44) - 1)

    @property
    def hgatp_ppn(self) -> int:
        return self.hgatp_val & ((1 << 44) - 1)

    @property
    def vs_mmu_mode(self) -> int:
        return (self.vsatp_val >> 60) & 0xF

    @property
    def hgatp_mode(self) -> int:
        return (self.hgatp_val >> 60) & 0xF

    @property
    def vmid(self) -> int:
        return (self.hgatp_val >> 44) & 0x3FFF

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
        """读取 pmpsplit CSR: PMP 条目拆分点.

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
