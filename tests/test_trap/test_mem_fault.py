#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""访存故障: 未对齐访问的完成方式、PMP/PMA 拒绝、缺页与 PTE 权限."""

import struct

import pytest

from pyremu.basic_types.exceptions import AccessFaultError, PageFaultError
from pyremu.core.hart import RiscvMode
from pyremu.core.priv_defs import (
    MSTATUS_MXR,
    MSTATUS_SUM,
)
from pyremu.emu.hart import Hart
from pyremu.emulator import Emulator
from pyremu.memory.bus import Bus
from pyremu.memory.mmu import sv39_vpn
from tests.test_trap.support import (
    make_pte,
    PTE_R,
    PTE_U,
    PTE_V,
    PTE_W,
    PTE_X,
)


class TestMemoryAccessFaults:
    """验证 mem_read / mem_write 的未对齐访问和 PMA 检查."""

    RAM_BASE = 0x8000_0000

    @pytest.fixture
    def hart(self) -> Hart:
        h = Hart(id=0)
        bus = Bus(ram_size=1024 * 1024, ram_base=0x8000_0000)
        h.mem_read_phy = bus.read
        h.mem_write_phy = bus.write
        h.bus = bus
        h.csrs["mtvec"].val = 0x80000000
        h.pc = 0x1000
        return h

    # ---- 未对齐访问 ----

    def test_lw_misaligned_reads_bytes(self, hart):
        """LW 从未对齐地址读取: 按字节完成, 不投递陷态."""
        pattern = bytes(range(8))
        hart.mem_write_phy(0x80001000, pattern)
        assert hart.mem_read(0x80001001, 4) == pattern[1:5]
        assert hart.mcause_val == 0, f"不应 trap, mcause={hart.mcause_val}"

    def test_lh_misaligned_reads_bytes(self, hart):
        """LH 从未对齐地址读取: 按字节完成, 不投递陷态."""
        pattern = bytes(range(8))
        hart.mem_write_phy(0x80001000, pattern)
        assert hart.mem_read(0x80001001, 2) == pattern[1:3]
        assert hart.mcause_val == 0

    def test_ld_misaligned_reads_bytes(self, hart):
        """LD 从 4 字节对齐地址读取: 按字节完成, 不投递陷态."""
        pattern = bytes(range(16))
        hart.mem_write_phy(0x80001000, pattern)
        assert hart.mem_read(0x80001004, 8) == pattern[4:12]
        assert hart.mcause_val == 0

    def test_sw_misaligned_writes_bytes(self, hart):
        """SW 到未对齐地址: 按字节完成, 不投递陷态."""
        hart.mem_write(0x80001001, b"\x01\x02\x03\x04")
        assert hart.mem_read_phy(0x80001000, 6) == b"\x00\x01\x02\x03\x04\x00"
        assert hart.mcause_val == 0, f"不应 trap, mcause={hart.mcause_val}"

    def test_sd_misaligned_writes_bytes(self, hart):
        """SD 到 4 字节对齐地址: 按字节完成, 不投递陷态."""
        hart.mem_write(0x80001004, bytes(range(8)))
        expected = b"\x00" * 4 + bytes(range(8)) + b"\x00" * 4
        assert hart.mem_read_phy(0x80001000, 16) == expected
        assert hart.mcause_val == 0

    def test_lw_aligned_succeeds(self, hart):
        """LW 从对齐地址正常读取."""
        # 先写入数据确保可读
        hart.mem_write_phy(0x80001000, b"\x01\x02\x03\x04")
        data = hart.mem_read(0x80001000, 4)
        assert data == b"\x01\x02\x03\x04"
        assert hart.mcause_val == 0

    def test_byte_access_always_aligned(self, hart):
        """1 字节 load/store 总是对齐."""
        hart.mem_write_phy(0x80001001, b"\x42")
        data = hart.mem_read(0x80001001, 1)
        assert data == b"\x42"
        assert hart.mcause_val == 0

    # ---- PMA 检查 ----

    def test_read_empty_hole_traps(self, hart):
        """读取既非主存也非设备的物理地址 -> LdAccessFault."""
        try:
            hart.mem_read(0x0000_0000, 4)
        except AccessFaultError:
            pass
        assert hart.mcause_val == 5, (
            f"应为 LdAccessFault(5), 实际={hart.mcause_val}"
        )

    def test_write_empty_hole_traps(self, hart):
        """写入既非主存也非设备的地址 -> StAccessFault."""
        try:
            hart.mem_write(0x4000_0000, b"\xff")
        except AccessFaultError:
            pass
        assert hart.mcause_val == 7, (
            f"应为 StAccessFault(7), 实际={hart.mcause_val}"
        )

    def test_read_ram_ok_pma(self, hart):
        """RAM 范围内读不触发 PMA 错误."""
        hart.mem_write_phy(0x80000000, b"\xaa\xbb")
        data = hart.mem_read(0x80000000, 2)
        assert data == b"\xaa\xbb"
        assert hart.mcause_val == 0

    # ---- 未对齐 + PMA 组合 ----

    def test_misaligned_read_hole_traps(self, hart):
        """未对齐读取既非主存也非设备的地址: 投递 LdAccessFault."""
        with pytest.raises(AccessFaultError):
            hart.mem_read(0x0000_0001, 4)
        assert hart.mcause_val == 5, (
            f"应为 LdAccessFault(5), 实际={hart.mcause_val}"
        )

    def test_misaligned_write_hole_traps(self, hart):
        """未对齐写入既非主存也非设备的地址: 投递 StAccessFault."""
        with pytest.raises(AccessFaultError):
            hart.mem_write(0x4000_0001, b"\x00\x01\x02\x03")
        assert hart.mcause_val == 7, (
            f"应为 StAccessFault(7), 实际={hart.mcause_val}"
        )


class TestPageFault:
    """验证 Sv39 模式下页表遍历失败时触发 LdPageFault / StPageFault.

    使用 bytearray 模拟物理内存 (绕过 Bus PMA 检查),
    在低物理地址 (0x1000–0x3FFF) 构建页表结构.
    """

    PAGE_SHIFT = 12
    SATP_MODE_SV39 = 8

    # 页表物理基址
    L1_BASE = 0x1000  # 根页表 (PPN=1)
    L2_BASE = 0x2000  # 二级页表 (PPN=2)
    L3_BASE = 0x3000  # 三级页表 (PPN=3)
    DATA_PA = 0x100000  # 数据页物理地址 (PPN=0x100)

    @pytest.fixture(autouse=True)
    def ram_ctx(self):
        """2 MiB 物理内存, 地址 [0, 2 MiB)."""
        ram = bytearray(2 * 1024 * 1024)

        def read_fn(addr: int, size: int) -> bytes:
            return bytes(ram[addr : addr + size])

        def write_fn(addr: int, data: bytes):
            for i, b in enumerate(data):
                ram[addr + i] = b

        self.ram_ctx = (ram, read_fn, write_fn)
        return self.ram_ctx

    @pytest.fixture
    def hart(self) -> Hart:
        """hart 注入 bytearray 内存后端, 初始为 Bare 模式."""
        _ram, read_fn, write_fn = self.ram_ctx
        h = Hart(id=0)
        # 本文件校验缺页类型与权限位, 故声明 Svadu 保留硬件置位 A/D.
        h.ratified_hart_attrs.isa_exts["svadu"] = True
        h.mem_read_phy = read_fn
        h.mem_write_phy = write_fn
        h.csrs["mtvec"].val = 0x80000000
        h.pc = 0x1000
        return h

    # -- helper --

    @staticmethod
    def _write_pte(ram: bytearray, table_base: int, index: int, pte_val: int):
        """在 *table_base* 页表的第 *index* 项写入 8 字节 PTE."""
        addr = table_base + index * 8
        data = pte_val.to_bytes(8, "little")
        ram[addr : addr + 8] = data

    def _setup_valid_4k(
        self,
        ram: bytearray,
        va: int = 0,
        target_pa: int | None = None,
    ):
        """构建完整 Sv39 三级 4 KiB 映射 va -> target_pa.

        使用 vpn2/vpn1/vpn0 作为各级页表的索引, 适用于任意 VA.
        """
        if target_pa is None:
            target_pa = self.DATA_PA
        vpn2, vpn1, vpn0 = sv39_vpn(va)
        target_ppn = target_pa >> self.PAGE_SHIFT

        # L1 (根) -> L2
        self._write_pte(
            ram,
            self.L1_BASE,
            vpn2,
            make_pte(PTE_V, self.L2_BASE >> self.PAGE_SHIFT),
        )
        # L2 -> L3
        self._write_pte(
            ram,
            self.L2_BASE,
            vpn1,
            make_pte(PTE_V, self.L3_BASE >> self.PAGE_SHIFT),
        )
        # L3 叶
        self._write_pte(
            ram,
            self.L3_BASE,
            vpn0,
            make_pte(PTE_V | PTE_R | PTE_W | PTE_X, target_ppn),
        )

    def _enable_sv39(self, hart: "Hart", root_ppn: int = 1):
        """将 hart 切换到 S 模式并启用 Sv39 (MMU 翻译仅在 S/U 模式生效).

        同时配置 PMP NAPOT 开放全部地址空间, 否则 S 模式下无 PMP 条目时
        PMP 默认拒绝所有访问.
        """
        hart.mode = RiscvMode.S
        # PMP: 1 条 NAPOT 规则覆盖全部地址空间 R+W+X
        hart.csrs["pmpcfg0"].val = 0x1F  # NAPOT, R+W+X
        hart.csrs["pmpaddr0"].val = 0x003F_FFFF_FFFF_FFFF
        hart.satp_val = (self.SATP_MODE_SV39 << 60) | root_ppn

    # ---- LdPageFault ----

    def test_ld_page_fault_root_pte_invalid(self, hart):
        """根页表条目 V=0 -> LdPageFault (13)."""
        ram, _read_fn, _write_fn = self.ram_ctx
        self._enable_sv39(hart)
        try:
            hart.mem_read(0x0, 4)
        except PageFaultError:
            pass
        assert hart.mcause_val == 13, (
            f"应为 LdPageFault(13), 实际={hart.mcause_val}"
        )

    def test_ld_page_fault_l2_pte_invalid(self, hart):
        """L2 条目 V=0 -> LdPageFault (13)."""
        ram, _read_fn, _write_fn = self.ram_ctx
        self._write_pte(
            ram,
            self.L1_BASE,
            0,
            make_pte(PTE_V, self.L2_BASE >> self.PAGE_SHIFT),
        )
        self._enable_sv39(hart)
        try:
            hart.mem_read(0x0, 4)
        except PageFaultError:
            pass
        assert hart.mcause_val == 13, (
            f"应为 LdPageFault(13), 实际={hart.mcause_val}"
        )

    def test_ld_page_fault_l3_pte_invalid(self, hart):
        """L3 叶条目 V=0 -> LdPageFault (13)."""
        ram, _read_fn, _write_fn = self.ram_ctx
        self._write_pte(
            ram,
            self.L1_BASE,
            0,
            make_pte(PTE_V, self.L2_BASE >> self.PAGE_SHIFT),
        )
        self._write_pte(
            ram,
            self.L2_BASE,
            0,
            make_pte(PTE_V, self.L3_BASE >> self.PAGE_SHIFT),
        )
        self._enable_sv39(hart)
        try:
            hart.mem_read(0x0, 4)
        except PageFaultError:
            pass
        assert hart.mcause_val == 13, (
            f"应为 LdPageFault(13), 实际={hart.mcause_val}"
        )

    def test_ld_page_fault_unsupported_mode(self, hart):
        """未实现的 satp 模式 (如 Sv48=9) -> LdPageFault."""
        _ram, _read_fn, _write_fn = self.ram_ctx
        hart.mode = RiscvMode.S
        hart.satp_val = (9 << 60) | 1
        try:
            hart.mem_read(0x0, 4)
        except PageFaultError:
            pass
        assert hart.mcause_val == 13, (
            f"应为 LdPageFault(13), 实际={hart.mcause_val}"
        )

    # ---- StPageFault ----

    def test_st_page_fault_invalid_pte(self, hart):
        """Sv39 下 store 遇到无效 PTE -> StPageFault (15)."""
        _ram, _read_fn, _write_fn = self.ram_ctx
        self._enable_sv39(hart)
        try:
            hart.mem_write(0x1000, b"\x01\x02\x03\x04")
        except PageFaultError:
            pass
        assert hart.mcause_val == 15, (
            f"应为 StPageFault(15), 实际={hart.mcause_val}"
        )

    def test_misaligned_load_unmapped_page_faults(self, hart):
        """未对齐读取落在未映射页: 投递 LdPageFault, mtval 为原始地址."""
        ram, _read_fn, _write_fn = self.ram_ctx
        self._setup_valid_4k(ram, va=0x0)
        self._enable_sv39(hart)
        with pytest.raises(PageFaultError):
            hart.mem_read(0x1001, 4)
        assert hart.mcause_val == 13, (
            f"应为 LdPageFault(13), 实际={hart.mcause_val}"
        )
        assert hart.mtval_val == 0x1001, (
            f"mtval 应为原始地址 0x1001, 实际={hart.mtval_val:#x}"
        )

    def test_cross_page_store_second_page_faults_writes_nothing(self, hart):
        """跨页存储的第二页缺页: mtval 为第二段地址, 第一页不被写入."""
        ram, _read_fn, _write_fn = self.ram_ctx
        self._setup_valid_4k(ram, va=0x0)
        self._enable_sv39(hart)
        old = b"\xef\xcd\xab\x89\x67\x45\x23\x01"
        ram[self.DATA_PA + 0xFF8 : self.DATA_PA + 0x1000] = old
        with pytest.raises(PageFaultError):
            hart.mem_write(0xFFC, b"\xbe\xba\xfe\xca\xef\xbe\xad\xde")
        assert hart.mcause_val == 15, (
            f"应为 StPageFault(15), 实际={hart.mcause_val}"
        )
        assert hart.mtval_val == 0x1000, (
            f"mtval 应为第二段地址 0x1000, 实际={hart.mtval_val:#x}"
        )
        assert (
            bytes(ram[self.DATA_PA + 0xFF8 : self.DATA_PA + 0x1000]) == old
        ), "第二页缺页时第一页不得被修改"

    # ---- 有效映射 — 不触发 PageFault ----

    def test_ld_succeeds_valid_mapping(self, hart):
        """完整 Sv39 映射下 load 应成功."""
        ram, _read_fn, _write_fn = self.ram_ctx
        self._setup_valid_4k(ram)
        self._enable_sv39(hart)
        # 在数据页写入预期值
        val = b"\xde\xad\xbe\xef"
        ram[self.DATA_PA : self.DATA_PA + 4] = val
        data = hart.mem_read(0x0, 4)
        assert data == val
        assert hart.mcause_val == 0, f"不应 trap, mcause={hart.mcause_val}"

    def test_st_succeeds_valid_mapping(self, hart):
        """完整 Sv39 映射下 store 应成功."""
        ram, _read_fn, _write_fn = self.ram_ctx
        self._setup_valid_4k(ram)
        self._enable_sv39(hart)
        val = b"\xca\xfe\xba\xbe"
        hart.mem_write(0x0, val)
        assert hart.mcause_val == 0, f"不应 trap, mcause={hart.mcause_val}"
        # 从物理内存验证写入
        assert bytes(ram[self.DATA_PA : self.DATA_PA + 4]) == val

    def test_ld_st_nonzero_va(self, hart):
        """非零 VA 的映射 (验证 VPN 索引正确)."""

        ram, _read_fn, _write_fn = self.ram_ctx
        va = 0x7FFFFFE000  # 一个非零 VA (Sv39 最高合法地址附近)
        self._setup_valid_4k(ram, va=va, target_pa=self.DATA_PA)
        self._enable_sv39(hart)
        val = b"\x11\x22\x33\x44"
        ram[self.DATA_PA : self.DATA_PA + 4] = val
        data = hart.mem_read(va, 4)
        assert data == val
        assert hart.mcause_val == 0

    # ---- Bare 模式 — 无 PageFault ----

    def test_bare_mode_no_page_fault(self, hart):
        """Bare 模式: VA = PA, 不做翻译, 不触发缺页异常."""
        ram, _read_fn, _write_fn = self.ram_ctx
        # 不设置 satp -> 默认 Bare (mode=0)
        # VA 0x5000 直接当 PA 用
        val = b"\x42\x42\x42\x42"
        ram[0x5000:0x5004] = val
        data = hart.mem_read(0x5000, 4)
        assert data == val
        assert hart.mcause_val == 0

    def test_bare_mode_st_no_page_fault(self, hart):
        """Bare 模式 store 也不应触发缺页异常."""
        ram, _read_fn, _write_fn = self.ram_ctx
        val = b"\xff\xee\xdd\xcc"
        hart.mem_write(0x6000, val)
        assert hart.mcause_val == 0
        assert bytes(ram[0x6000:0x6004]) == val

    # ---- 页错误优先于 PMA ----

    def test_page_fault_before_pma(self, hart):
        """Sv39 翻译失败直接报 PageFault, 不会走到 PMA 检查."""
        _ram, _read_fn, _write_fn = self.ram_ctx
        self._enable_sv39(hart)
        try:
            hart.mem_read(0x80000000, 4)
        except PageFaultError:
            pass
        assert hart.mcause_val == 13, (
            f"应为 LdPageFault(13), 翻译失败不应转为 LdAccessFault, "
            f"实际={hart.mcause_val}"
        )

    # ---- TLB 缓存后仍正确 ----

    def test_tlb_caches_and_page_fault_on_miss(self, hart):
        """TLB miss -> 页表遍历, 无效 PTE -> PageFault; 重复也不走运."""
        ram, _read_fn, _write_fn = self.ram_ctx
        self._setup_valid_4k(ram, va=0x0)
        self._enable_sv39(hart)
        ram[self.DATA_PA : self.DATA_PA + 4] = b"\x01\x02\x03\x04"
        assert hart.mem_read(0x0, 4) == b"\x01\x02\x03\x04"
        assert hart.mem_read(0x0, 4) == b"\x01\x02\x03\x04"

        try:
            hart.mem_read(0x1000, 4)
        except PageFaultError:
            pass
        assert hart.mcause_val == 13, (
            f"TLB miss 后无效 PTE 应触发 LdPageFault, 实际={hart.mcause_val}"
        )


class TestPtePermissionEnforcement(TestPageFault):
    """PTE 权限位检查回归 — mem_read/mem_write/check_instruction_fetch.

    回归: ``translate_addr`` 曾将 dtlb 条目 perm 硬编码为 0xF 且从不调用
    ``_check_pte_perm``, 导致 X=0 页可读、W=0 页可写、S 模式无 SUM 可读 U 页、
    S 模式可取指 U 页等越权访问静默通过。本类锁定修复后的正确拒绝/放行行为。
    """

    def _map_leaf(
        self,
        ram: bytearray,
        va: int = 0,
        *,
        perm: int = 0,
    ):
        """构建三级 Sv39 映射 va -> DATA_PA, 叶 PTE 权限位为 perm."""
        vpn0 = (va >> 12) & 0x1FF
        vpn1 = (va >> 21) & 0x1FF
        vpn2 = (va >> 30) & 0x1FF
        target_ppn = self.DATA_PA >> self.PAGE_SHIFT
        self._write_pte(
            ram,
            self.L1_BASE,
            vpn2,
            make_pte(PTE_V, self.L2_BASE >> self.PAGE_SHIFT),
        )
        self._write_pte(
            ram,
            self.L2_BASE,
            vpn1,
            make_pte(PTE_V, self.L3_BASE >> self.PAGE_SHIFT),
        )
        self._write_pte(
            ram,
            self.L3_BASE,
            vpn0,
            make_pte(PTE_V | perm, target_ppn),
        )

    # ---- 读权限 ----

    def test_mem_read_execute_only_page_faults(self, hart):
        """X=1/R=0 且 MXR=0: S 模式读 -> LdPageFault (13)."""
        ram, _read_fn, _write_fn = self.ram_ctx
        self._map_leaf(ram, perm=PTE_X)
        self._enable_sv39(hart)
        with pytest.raises(PageFaultError):
            hart.mem_read(0x0, 4)
        assert hart.mcause_val == 13, (
            f"应为 LdPageFault(13), 实际={hart.mcause_val}"
        )

    def test_mem_read_execute_only_with_mxr_allowed(self, hart):
        """X=1/R=0 且 MXR=1: S 模式读应成功."""
        ram, _read_fn, _write_fn = self.ram_ctx
        self._map_leaf(ram, perm=PTE_X)
        self._enable_sv39(hart)
        ram[self.DATA_PA : self.DATA_PA + 4] = b"\xde\xad\xbe\xef"
        hart.mstatus_val |= MSTATUS_MXR
        assert hart.mem_read(0x0, 4) == b"\xde\xad\xbe\xef"
        assert hart.mcause_val == 0, f"不应 trap, mcause={hart.mcause_val}"

    # ---- 写权限 ----

    def test_mem_write_readonly_page_faults(self, hart):
        """R=1/W=0 (R-X 代码页): S 模式写 -> StPageFault (15)."""
        ram, _read_fn, _write_fn = self.ram_ctx
        self._map_leaf(ram, perm=PTE_R | PTE_X)
        self._enable_sv39(hart)
        with pytest.raises(PageFaultError):
            hart.mem_write(0x0, b"\x01\x02\x03\x04")
        assert hart.mcause_val == 15, (
            f"应为 StPageFault(15), 实际={hart.mcause_val}"
        )

    def test_mem_write_rw_page_succeeds(self, hart):
        """R=1/W=1: S 模式写应成功 (正向对照)."""
        ram, _read_fn, _write_fn = self.ram_ctx
        self._map_leaf(ram, perm=PTE_R | PTE_W)
        self._enable_sv39(hart)
        hart.mem_write(0x0, b"\x01\x02\x03\x04")
        assert hart.mcause_val == 0, f"不应 trap, mcause={hart.mcause_val}"
        assert (
            bytes(ram[self.DATA_PA : self.DATA_PA + 4]) == b"\x01\x02\x03\x04"
        )

    # ---- SUM (S 模式访问 U 页) ----

    def test_smode_read_user_page_without_sum_faults(self, hart):
        """U=1 且 SUM=0: S 模式读 -> LdPageFault (13)."""
        ram, _read_fn, _write_fn = self.ram_ctx
        self._map_leaf(ram, perm=PTE_R | PTE_U)
        self._enable_sv39(hart)
        with pytest.raises(PageFaultError):
            hart.mem_read(0x0, 4)
        assert hart.mcause_val == 13, (
            f"应为 LdPageFault(13), 实际={hart.mcause_val}"
        )

    def test_smode_read_user_page_with_sum_allowed(self, hart):
        """U=1 且 SUM=1: S 模式读应成功."""
        ram, _read_fn, _write_fn = self.ram_ctx
        self._map_leaf(ram, perm=PTE_R | PTE_U)
        self._enable_sv39(hart)
        ram[self.DATA_PA : self.DATA_PA + 4] = b"\xaa\xbb\xcc\xdd"
        hart.mstatus_val |= MSTATUS_SUM
        assert hart.mem_read(0x0, 4) == b"\xaa\xbb\xcc\xdd"
        assert hart.mcause_val == 0, f"不应 trap, mcause={hart.mcause_val}"

    # ---- 取指权限 ----

    def test_fetch_non_executable_page_faults(self, hart):
        """X=0: S 模式取指 -> InstrPageFault (12)."""
        ram, _read_fn, _write_fn = self.ram_ctx
        self._map_leaf(ram, perm=PTE_R | PTE_W)
        self._enable_sv39(hart)
        ok, _pa = hart.check_instruction_fetch(0x0)
        assert not ok
        assert hart.mcause_val == 12, (
            f"应为 InstrPageFault(12), 实际={hart.mcause_val}"
        )

    def test_smode_fetch_user_page_faults(self, hart):
        """U=1/X=1: S 模式取指 -> InstrPageFault (12), 即使 SUM=1 也不放行."""
        ram, _read_fn, _write_fn = self.ram_ctx
        self._map_leaf(ram, perm=PTE_X | PTE_U)
        self._enable_sv39(hart)
        hart.mstatus_val |= MSTATUS_SUM  # SUM 仅影响数据访问, 不影响取指
        ok, _pa = hart.check_instruction_fetch(0x0)
        assert not ok
        assert hart.mcause_val == 12, (
            f"应为 InstrPageFault(12), 实际={hart.mcause_val}"
        )

    def test_fetch_executable_page_succeeds(self, hart):
        """X=1/U=0: S 模式取指应成功 (正向对照)."""
        ram, _read_fn, _write_fn = self.ram_ctx
        self._map_leaf(ram, perm=PTE_X)
        self._enable_sv39(hart)
        ok, pa = hart.check_instruction_fetch(0x0)
        assert ok
        assert pa == self.DATA_PA
        assert hart.mcause_val == 0, f"不应 trap, mcause={hart.mcause_val}"


class TestLoadPageFaultPreservesRd(TestPageFault):
    """回归: 页错误时 load/store handler 不能覆盖目标寄存器.

    修复前 ``mem_read`` / ``mem_write`` 在触发 trap 后返回假数据
    (b\"\\x00\" * size), handler 继续执行并将 0 写入 rd ->寄存器损坏.
    修复后 ``mem_read`` / ``mem_write`` 抛出 ``MemoryAccessError``,
    ``exec_instr`` 捕获并返回 0, 内核 trap handler 看到故障前的寄存器状态.

    覆盖: LD / SD / C.LD / C.SD / AMO LR.W
    """

    # 以下七项不再覆写 TestPageFault 的同名用例: 覆写版本是空函数体且被标记跳过,
    # 既未断言任何内容, 又遮蔽了父类中可直接通过的真实实现。父类实现现已与
    # mem_read/mem_write 抛出 MemoryAccessError 的行为一致, 故直接继承。

    def _setup_sv39_for(
        self,
        hart,
        ram: bytearray,
        valid_va: int,
        valid_pa: int,
    ):
        """建立单页 Sv39 映射 (仅 valid_va ->valid_pa 可访问)."""
        vpn0 = (valid_va >> 12) & 0x1FF
        root_ppn = self.L1_BASE >> self.PAGE_SHIFT
        self._write_pte(
            ram,
            self.L1_BASE,
            0,
            make_pte(PTE_V, self.L2_BASE >> self.PAGE_SHIFT),
        )
        self._write_pte(
            ram,
            self.L2_BASE,
            0,
            make_pte(PTE_V, self.L3_BASE >> self.PAGE_SHIFT),
        )
        self._write_pte(
            ram,
            self.L3_BASE,
            vpn0,
            make_pte(PTE_V | PTE_R, valid_pa >> self.PAGE_SHIFT),
        )
        hart.satp_val = (8 << 60) | root_ppn  # Sv39
        hart.mode = RiscvMode.S
        # PMP: 1 条 NAPOT 规则覆盖全部地址空间 R+W+X,
        # 否则 S 模式下页表遍历被拒绝
        hart.csrs["pmpcfg0"].val = 0x1F
        hart.csrs["pmpaddr0"].val = 0x003F_FFFF_FFFF_FFFF
        # 委派页错误到 S 模式, 使 trap 保持在 S 模式
        hart.csrs["medeleg"].val = (1 << 12) | (1 << 13) | (1 << 15)

    # ---- LD: rd 不被页错误清零 ----

    def test_ld_pagefault_preserves_rd(self, hart):
        """LD 触发 LdPageFault 后 rd (x13/a3) 保持原值不被清零."""
        ram, read_fn, write_fn = self.ram_ctx
        hart.mem_read_phy = read_fn
        hart.mem_write_phy = write_fn
        hart.csrs["stvec"].val = 0x80004000

        valid_va = 0x1000
        valid_pa = 0x100000
        fault_va = 0x2000
        self._setup_sv39_for(hart, ram, valid_va, valid_pa)

        saved_val = 0xDEADBEEF
        hart.gprs[13] = saved_val  # a3

        instr_addr = valid_pa
        lo12 = fault_va & 0xFFF
        addi_instr = 0x000E0E13 | ((lo12 & 0xFFF) << 20)
        ld_instr = 0x000E3683  # ld x13, 0(x28)
        ram[instr_addr : instr_addr + 4] = struct.pack("<I", addi_instr)
        ram[instr_addr + 4 : instr_addr + 8] = struct.pack("<I", ld_instr)

        hart.pc = valid_va
        advance = hart.exec_instr(addi_instr)
        assert advance == 4
        hart.pc += advance

        advance = hart.exec_instr(ld_instr)
        assert advance == 0, f"LD->page fault 后 advance 应为 0, 实际={advance}"
        assert hart.gprs[13] == saved_val, (
            f"LdPageFault 后 a3 被清零! 期望={saved_val:#x}, "
            f"实际={hart.gprs[13]:#x}"
        )
        assert hart.mode == RiscvMode.S

    def test_sd_pagefault_pc_to_stvec(self, hart):
        """SD 触发 StPageFault 后 PC 跳转到 stvec, 不推进."""
        ram, read_fn, write_fn = self.ram_ctx
        hart.mem_read_phy = read_fn
        hart.mem_write_phy = write_fn
        hart.csrs["stvec"].val = 0x80004000

        valid_va = 0x1000
        valid_pa = 0x100000
        fault_va = 0x2000
        self._setup_sv39_for(hart, ram, valid_va, valid_pa)

        lo12 = fault_va & 0xFFF
        addi_instr = 0x000E0E13 | ((lo12 & 0xFFF) << 20)
        sd_instr = 0x005E3023  # sd x5, 0(x28)
        ram[valid_pa : valid_pa + 4] = struct.pack("<I", addi_instr)
        ram[valid_pa + 4 : valid_pa + 8] = struct.pack("<I", sd_instr)
        hart.gprs[5] = 0x41414141

        hart.pc = valid_va
        advance = hart.exec_instr(addi_instr)
        assert advance == 4
        hart.pc += advance

        advance = hart.exec_instr(sd_instr)
        assert advance == 0, f"SD->page fault 后 advance 应为 0, 实际={advance}"
        assert hart.mode == RiscvMode.S

    def test_cld_pagefault_preserves_rd(self, hart):
        """C.LD 触发 LdPageFault 后 rd 保持原值."""
        ram, read_fn, write_fn = self.ram_ctx
        hart.mem_read_phy = read_fn
        hart.mem_write_phy = write_fn
        hart.csrs["stvec"].val = 0x80004000

        valid_va = 0x1000
        valid_pa = 0x100000
        fault_va = 0x2000
        self._setup_sv39_for(hart, ram, valid_va, valid_pa)

        saved_val = 0xA5A5A5A5
        hart.gprs[10] = saved_val  # a0

        lo12 = fault_va & 0xFFF
        addi_instr = 0x000E0E13 | ((lo12 & 0xFFF) << 20)
        c_ld = 0x60C8  # C.LD rd'=x10(a0), rs1'=x28(t3), uimm=0
        ram[valid_pa : valid_pa + 4] = struct.pack("<I", addi_instr)
        ram[valid_pa + 4 : valid_pa + 6] = struct.pack("<H", c_ld)

        hart.pc = valid_va
        advance = hart.exec_instr(addi_instr)
        assert advance == 4
        hart.pc += advance

        advance = hart.exec_instr(c_ld)
        assert advance == 0, (
            f"C.LD->page fault 后 advance 应为 0, 实际={advance}"
        )
        assert hart.gprs[10] == saved_val, (
            f"C.LD page fault 后 a0 被清零! 期望={saved_val:#x}, "
            f"实际={hart.gprs[10]:#x}"
        )
        assert hart.mode == RiscvMode.S

    def test_csd_pagefault_pc_to_stvec(self, hart):
        """C.SD 触发 StPageFault 后 PC 跳转到 stvec."""
        ram, read_fn, write_fn = self.ram_ctx
        hart.mem_read_phy = read_fn
        hart.mem_write_phy = write_fn
        hart.csrs["stvec"].val = 0x80004000

        valid_va = 0x1000
        valid_pa = 0x100000
        fault_va = 0x2000
        self._setup_sv39_for(hart, ram, valid_va, valid_pa)

        lo12 = fault_va & 0xFFF
        addi_instr = 0x000E0E13 | ((lo12 & 0xFFF) << 20)
        c_sd = 0xE184  # C.SD rs2'=x8(s0), rs1'=x28(t3), uimm=0
        ram[valid_pa : valid_pa + 4] = struct.pack("<I", addi_instr)
        ram[valid_pa + 4 : valid_pa + 6] = struct.pack("<H", c_sd)
        hart.gprs[8] = 0xBBBBBBBB

        hart.pc = valid_va
        advance = hart.exec_instr(addi_instr)
        assert advance == 4
        hart.pc += advance

        advance = hart.exec_instr(c_sd)
        assert advance == 0, (
            f"C.SD->page fault 后 advance 应为 0, 实际={advance}"
        )
        assert hart.mode == RiscvMode.S

    def test_lr_pagefault_preserves_rd(self, hart):
        """LR.W 触发 LdPageFault 后 rd 保持原值, 不设 reservation."""
        ram, read_fn, write_fn = self.ram_ctx
        hart.mem_read_phy = read_fn
        hart.mem_write_phy = write_fn
        hart.csrs["stvec"].val = 0x80004000

        valid_va = 0x1000
        valid_pa = 0x100000
        fault_va = 0x2000
        self._setup_sv39_for(hart, ram, valid_va, valid_pa)

        saved_val = 0xCAFECAFE
        hart.gprs[10] = saved_val  # a0

        lo12 = fault_va & 0xFFF
        addi_instr = 0x000E0E13 | ((lo12 & 0xFFF) << 20)
        lr_w = 0x100E252F  # lr.w a0, (t3)
        ram[valid_pa : valid_pa + 4] = struct.pack("<I", addi_instr)
        ram[valid_pa + 4 : valid_pa + 8] = struct.pack("<I", lr_w)

        hart.pc = valid_va
        advance = hart.exec_instr(addi_instr)
        assert advance == 4
        hart.pc += advance

        advance = hart.exec_instr(lr_w)
        assert advance == 0, (
            f"LR.W->page fault 后 advance 应为 0, 实际={advance}"
        )
        assert hart.gprs[10] == saved_val, (
            f"LR.W page fault 后 a0 被清零! 期望={saved_val:#x}, "
            f"实际={hart.gprs[10]:#x}"
        )
        assert hart.reservation_valid == 0, "page fault 后不应设置 reservation"
        assert hart.mode == RiscvMode.S


# ============================================================
#  PMA 空洞地址访问经取指-执行流水线触发 AccessFault
# ============================================================


class TestBusErrorOnUnmappedAccess:
    """通过完整取指-执行流水线触发 Bus error, 验证不存在任何设备的地址区域
    引起 AccessFault.

    模拟 Linux 内核启动中探访未映射 MMIO 地址时发生的 Bus error 场景.
    与 ``test_trap/test_memory_fault.py::TestMemoryAccessFaults`` 的区别:
    本测试经过取指、译码、执行、地址翻译、PMP 与 PMA 的完整路径,
    而非直接调用 ``mem_read`` / ``mem_write``.
    """

    RAM_BASE = 0x8000_0000
    HOLE_ADDR = 0x5000_0000  # 非 RAM、非设备 MMIO、非引导只读存储器的空洞地址

    @pytest.fixture
    def emu(self) -> Emulator:
        emu = Emulator(harts_num=1)
        return emu

    def test_load_from_unmapped_addr_traps(self, emu):
        """lw 从空洞地址读取 -> 经完整流水线触发 LdAccessFault."""
        h = emu.harts[0]
        h.pc = self.RAM_BASE
        # 将目标地址放入 x10 (rs1)
        h.gprs[10] = self.HOLE_ADDR

        # lw x5, 0(x10): opcode=0000011 funct3=010 rd=5 rs1=10 imm=0
        instr = (0 << 20) | (10 << 15) | (2 << 12) | (5 << 7) | 0x3
        emu.load_code(self.RAM_BASE, instr.to_bytes(4, "little"))

        emu.step()

        # 应触发 LdAccessFault (mcause = 5)
        assert h.mcause_val == 5, (
            f"应为 LdAccessFault (5), 实际 mcause={h.mcause_val}"
        )
        # PC 应跳转到 mtvec (默认 0x0), 而非停留在加载指令之后
        assert h.pc != self.RAM_BASE + 4, (
            f"PC 不应指向下一条指令, 应已跳转到 mtvec handler, "
            f"实际 pc={h.pc:#x}"
        )

    def test_store_to_unmapped_addr_traps(self, emu):
        """sw 到空洞地址 -> 经完整流水线触发 StAccessFault."""
        h = emu.harts[0]
        h.pc = self.RAM_BASE
        h.gprs[10] = self.HOLE_ADDR  # rs1 = 目标地址
        h.gprs[11] = 0xDEAD_BEEF  # rs2 = 写入值

        # sw x11, 0(x10): opcode=0100011 funct3=010 rs2=11 rs1=10 imm=0
        instr = (0 << 25) | (11 << 20) | (10 << 15) | (2 << 12) | 0x23
        emu.load_code(self.RAM_BASE, instr.to_bytes(4, "little"))

        emu.step()

        # 应触发 StAccessFault (mcause = 7)
        assert h.mcause_val == 7, (
            f"应为 StAccessFault (7), 实际 mcause={h.mcause_val}"
        )
        assert h.pc != self.RAM_BASE + 4, (
            f"PC 应已跳转到 mtvec handler, 实际 pc={h.pc:#x}"
        )

    def test_device_addr_load_succeeds(self, emu):
        """从已注册设备 MMIO 地址读取不触发 Bus error (经过设备路径)."""
        h = emu.harts[0]
        h.pc = self.RAM_BASE
        # UART 基址 (默认 0x1000_0000) 已注册为设备
        uart_base = 0x1000_0000
        h.gprs[10] = uart_base

        # lw x5, 0(x10)
        instr = (0 << 20) | (10 << 15) | (2 << 12) | (5 << 7) | 0x3
        emu.load_code(self.RAM_BASE, instr.to_bytes(4, "little"))

        emu.step()

        # UART 是已注册设备, 不应触发 AccessFault
        assert h.mcause_val != 5, (
            f"设备 MMIO 读取不应触发 LdAccessFault, 实际 mcause={h.mcause_val}"
        )

    def test_ram_boundary_crossing_traps(self, emu):
        """跨 RAM 边界的 load -> LdAccessFault (部分字节在空洞中)."""
        h = emu.harts[0]
        h.pc = self.RAM_BASE
        # 定位到 RAM 最后 4 字节, ld 8 字节 -> 高 4 字节溢出到空洞
        ram_end = self.RAM_BASE + emu.bus.ram_size
        h.gprs[10] = ram_end - 4

        # ld x5, 0(x10): opcode=0000011 funct3=011 rd=5 rs1=10 imm=0
        instr = (0 << 20) | (10 << 15) | (3 << 12) | (5 << 7) | 0x3
        emu.load_code(self.RAM_BASE, instr.to_bytes(4, "little"))

        emu.step()

        # PMA 检查应拒绝跨边界访问
        assert h.mcause_val == 5, (
            f"跨边界访问应触发 LdAccessFault(5), 实际 mcause={h.mcause_val}"
        )
