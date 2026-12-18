#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""MMU 测试: PTE 字段操作、Sv39 页表遍历、地址翻译、hart 级集成."""

import pytest

from pyremu.core.hart import HartWithRegs, RiscvMode
from pyremu.core.trap_def import TrapType
from pyremu.emu.hart import Hart
from pyremu.emulator import Emulator
from pyremu.interrupt.clint import CLINT
from pyremu.memory.bus import Bus
from pyremu.memory.consts import (
    PAGE_SHIFT,
    PTE_A,
    PTE_D,
    PTE_R,
    PTE_U,
    PTE_V,
    PTE_W,
    PTE_X,
    SATP_MODE_BARE,
    SATP_MODE_SV39,
)
from pyremu.memory.mmu import (
    MemAccessMode,
    PageWalkAccess,
    PTE,
    reject_ad_update,
    sv39_decompose_va,
    sv39_two_stage_translate,
    sv39_vpn,
    sv39_walk,
    translate_va,
    TwoStageRoots,
)
from pyremu.memory.tlb import TlbAttrs
from pyremu.platform import PlatformConfig
from tests.conftest import make_test_ram
from tests.hart_helpers import make_hart, make_pmp


class TestPTEFlags:
    """PTE 标志位的读写."""

    def test_default_zero(self):
        pte = PTE()
        assert pte.raw == 0
        assert not pte.v and not pte.r and not pte.w and not pte.x

    def test_set_v(self):
        pte = PTE()
        pte.v = True
        assert pte.raw & PTE_V
        pte.v = False
        assert not (pte.raw & PTE_V)

    def test_set_rwx(self):
        pte = PTE()
        pte.r = True
        pte.w = True
        pte.x = True
        assert pte.r and pte.w and pte.x
        assert pte.raw & (PTE_R | PTE_W | PTE_X)

    def test_set_ugad(self):
        pte = PTE()
        pte.u = True
        pte.g = True
        pte.a = True
        pte.d = True
        assert pte.u and pte.g and pte.a and pte.d

    def test_flags_independent(self):
        """各标志位应互不干扰."""
        pte = PTE()
        pte.r = True
        assert pte.r and not pte.w and not pte.x
        pte.w = True
        assert pte.r and pte.w and not pte.x
        # 清除 r 不影响 w
        pte.r = False
        assert not pte.r and pte.w

    def test_from_int(self):
        pte = PTE.from_int(0xF)  # V=1, R=1, W=1, X=1
        assert pte.v and pte.r and pte.w and pte.x

    def test_to_int(self):
        pte = PTE()
        pte.v = True
        pte.r = True
        assert pte.to_int() == (PTE_V | PTE_R)


class TestPTEPPN:
    """PTE 物理页号 (PPN) 的拆分与组合."""

    def test_ppn_write_read(self):
        pte = PTE()
        pte.ppn = 0x12345
        assert pte.ppn == 0x12345

    def test_ppn_zero(self):
        pte = PTE()
        pte.ppn = 0
        assert pte.ppn == 0
        assert pte.ppn0 == 0
        assert pte.ppn1 == 0
        assert pte.ppn2 == 0

    def test_ppn_max(self):
        """44 位 PPN 的最大值."""
        max_ppn = (1 << 44) - 1
        pte = PTE()
        pte.ppn = max_ppn
        assert pte.ppn == max_ppn

    def test_ppn0_field(self):
        """PPN[0] 占 bits 19:10 (10 bits)."""
        pte = PTE()
        pte.raw = 0x3FF << 10  # 全部 10 位置 1
        assert pte.ppn0 == 0x3FF

    def test_ppn1_field(self):
        """PPN[1] 占 bits 28:20 (9 bits)."""
        pte = PTE()
        pte.raw = 0x1FF << 20
        assert pte.ppn1 == 0x1FF

    def test_ppn2_field(self):
        """PPN[2] 占 bits 53:29."""
        pte = PTE()
        pte.raw = 0x1FF << 29
        assert pte.ppn2 == 0x1FF

    def test_ppn_does_not_affect_flags(self):
        """写 PPN 不应影响标志位."""
        pte = PTE()
        pte.r = True
        pte.w = True
        pte.ppn = 0xABCDEF
        assert pte.r and pte.w, "标志位应保持不变"


class TestPTELeafDetection:
    """叶节点 / 指针判断."""

    def test_invalid_is_not_leaf(self):
        pte = PTE()  # V=0
        assert not pte.is_leaf()
        assert not pte.is_ptr()

    def test_pointer_is_not_leaf(self):
        """仅 V 置位, R/W/X 全 0: 非叶节点 (指针)."""
        pte = PTE()
        pte.v = True
        assert not pte.is_leaf()
        assert pte.is_ptr()

    def test_readable_is_leaf(self):
        pte = PTE()
        pte.v = True
        pte.r = True
        assert pte.is_leaf()

    def test_executable_is_leaf(self):
        pte = PTE()
        pte.v = True
        pte.x = True
        assert pte.is_leaf()

    def test_rwx_all_is_leaf(self):
        pte = PTE()
        pte.v = True
        pte.r = True
        pte.w = True
        pte.x = True
        assert pte.is_leaf()
        assert not pte.is_ptr()

    def test_w_only_is_leaf_with_reserved_encoding(self):
        """仅 W 置位 (R 与 X 均为 0): 属保留编码, 仍按叶页表项处理.

        若按指针项处理, 遍历会进入该页继续读取"页表项", 并在其内容上置位
        A 位; 按叶子项处理后由权限检查拒绝该次访问.
        """
        pte = PTE()
        pte.v = True
        pte.w = True
        assert pte.is_leaf(), "W 置位而 R 清零仍按叶页表项处理"
        assert not pte.is_ptr()
        assert not pte.check_perm(
            want_r=True, want_w=False, want_x=False, is_user=False
        )
        assert not pte.check_perm(
            want_r=False, want_w=True, want_x=False, is_user=False
        )


class TestPTECheckPerm:
    """权限检查."""

    @pytest.fixture
    def user_pte(self) -> PTE:
        pte = PTE()
        pte.v = True
        pte.r = True
        pte.w = True
        pte.u = True  # 用户可访问
        return pte

    @pytest.fixture
    def supervisor_pte(self) -> PTE:
        pte = PTE()
        pte.v = True
        pte.r = True
        pte.x = True
        # u=False -> 仅 S/M 可访问
        return pte

    def test_user_access_allowed(self, user_pte):
        assert user_pte.check_perm(
            want_r=True, want_w=False, want_x=False, is_user=True
        )

    def test_user_access_denied_without_u(self, supervisor_pte):
        assert not supervisor_pte.check_perm(
            want_r=True, want_w=False, want_x=False, is_user=True
        )

    def test_supervisor_access_allowed_without_u(self, supervisor_pte):
        assert supervisor_pte.check_perm(
            want_r=True, want_w=False, want_x=False, is_user=False
        )

    def test_write_denied_without_w(self, user_pte):
        user_pte.w = False
        assert not user_pte.check_perm(
            want_r=True, want_w=True, want_x=False, is_user=False
        )

    def test_execute_denied_without_x(self, user_pte):
        assert not user_pte.check_perm(
            want_r=False, want_w=False, want_x=True, is_user=False
        )

    def test_invalid_pte_denies_all(self):
        pte = PTE()  # v=0
        assert not pte.check_perm(
            want_r=True, want_w=False, want_x=False, is_user=False
        )


class TestVpnDecomposition:
    """虚拟地址 VPN 分解."""

    def test_sv39_zero_va(self):
        vpn2, vpn1, vpn0 = sv39_vpn(0)
        assert vpn2 == 0 and vpn1 == 0 and vpn0 == 0

    def test_sv39_vpn0_field(self):
        """VA[20:12] -> vpn0, 测试边界."""
        # 设置 VA[20:12] = 0x1FF
        va = 0x1FF << 12
        _, _, vpn0 = sv39_vpn(va)
        assert vpn0 == 0x1FF

    def test_sv39_vpn1_field(self):
        """VA[29:21] -> vpn1."""
        va = 0x1FF << 21
        _, vpn1, _ = sv39_vpn(va)
        assert vpn1 == 0x1FF

    def test_sv39_vpn2_field(self):
        """VA[38:30] -> vpn2."""
        va = 0x1FF << 30
        vpn2, _, _ = sv39_vpn(va)
        assert vpn2 == 0x1FF

    def test_sv39_offset_not_in_vpn(self):
        """VA[11:0] 的页内偏移不应影响 VPN."""
        va = 0xFFF  # 全部 offset 位置 1
        vpn2, vpn1, vpn0 = sv39_vpn(va)
        assert vpn2 == 0 and vpn1 == 0 and vpn0 == 0

    def test_own_decomposer_unshadowed_by_native_one(self):
        """本模块与加速执行库的同名分解函数并存, 两者互不遮蔽.

        本模块的 ``sv39_decompose_va`` 返回四元组, 供调试器页表展示使用;
        加速执行库的同名函数返回带 vpn2/vpn1/vpn0 字段的结构体, 由
        ``sv39_vpn`` 调用. 二者同名, 导入时必须另取短名, 否则本模块的定义会
        遮蔽导入, ``sv39_vpn`` 取不到 vpn2 字段并抛出 AttributeError.
        """
        # 按 (vpn2 << 30) | (vpn1 << 21) | (vpn0 << 12) | offset 构造,
        # 四个字段取值互不相同, 任一字段串位都会被断言发现
        va = (0x48 << 30) | (0x1A2 << 21) | (0x34 << 12) | 0x678
        assert va == 0x1234434678
        vpn2, vpn1, vpn0 = sv39_vpn(va)
        own2, own1, own0, offset = sv39_decompose_va(va)

        # 两条路径在共有的三个字段上必须一致
        assert (vpn2, vpn1, vpn0) == (0x48, 0x1A2, 0x34)
        assert (own2, own1, own0) == (vpn2, vpn1, vpn0)
        # 页内偏移只由本模块的版本返回, 加速执行库的版本不返回它
        assert offset == 0x678


class TestSv39Walk:
    """Sv39 三级页表遍历."""

    @pytest.fixture
    def ram_ctx(self):
        """提供一个 2 MiB 的物理内存."""
        return make_test_ram()

    def _write_pte(self, ram, write_fn, addr: int, pte: PTE):
        """向物理内存写入一个 PTE."""
        data = pte.to_int().to_bytes(8, "little")
        write_fn(addr, data)

    def test_simple_4kib_page(self, ram_ctx):
        """三级 4 KiB 页: 每一级都跳转到下一级页表."""
        ram, read_fn, write_fn = ram_ctx

        # 根页表在 PPN=1 (物理地址 0x1000)
        root_ppn = 1
        l1_pte = PTE()
        l1_pte.v = True
        l1_pte.ppn = 2  # 二级页表在 PPN=2
        self._write_pte(ram, write_fn, (1 << PAGE_SHIFT), l1_pte)

        # 二级页表在 PPN=2, 物理地址 0x2000
        l2_pte = PTE()
        l2_pte.v = True
        l2_pte.ppn = 3  # 三级页表在 PPN=3
        self._write_pte(ram, write_fn, (2 << PAGE_SHIFT), l2_pte)

        # 三级页表叶 PTE: 映射 VPN(0,0,0) 到 PPN=0x40
        l3_pte = PTE()
        l3_pte.v = True
        l3_pte.r = True
        l3_pte.w = True
        l3_pte.x = True
        l3_pte.ppn = 0x40
        self._write_pte(ram, write_fn, (3 << PAGE_SHIFT), l3_pte)

        satp = (SATP_MODE_SV39 << 60) | root_ppn
        va = 0x0
        ok, pa, _perm = translate_va(va, satp, read_fn)
        assert ok, "三层 4 KiB 页遍历应成功"
        assert pa == 0x40000, f"PA 应为 0x40000, 得到 0x{pa:x}"

    def test_page_offset_preserved(self, ram_ctx):
        """VA 页内偏移应正确传递到 PA (2 MiB 大页)."""
        ram, read_fn, write_fn = ram_ctx

        # 2 MiB 大页: 第 2 级命中, PTE.ppn[9:0] 由 VA.vpn[0] 提供
        root_ppn = 1
        l1_pte = PTE()
        l1_pte.v = True
        l1_pte.ppn = 2
        self._write_pte(ram, write_fn, (1 << PAGE_SHIFT), l1_pte)

        # 二级页表: 2 MiB 大页, PPN[43:9] 部分 = 0x20, 即 PA 基址 0x2000000
        l2_pte = PTE()
        l2_pte.v = True
        l2_pte.r = True
        l2_pte.ppn = 0x4000  # PPN[43:9] = 0x20, PPN[8:0] = 0
        self._write_pte(ram, write_fn, (2 << PAGE_SHIFT), l2_pte)

        satp = (SATP_MODE_SV39 << 60) | root_ppn
        # va: vpn0=0x1AB, offset=0xABC
        va = (0x1AB << 12) | 0xABC
        ok, pa, _perm = translate_va(va, satp, read_fn)
        assert ok
        # PA: PPN[43:9]=0x20, PPN[8:0]=vpn0=0x1AB, offset=0xABC
        expected_pa = (0x41AB << 12) | 0xABC
        assert pa == expected_pa, f"PA=0x{pa:x}, expected=0x{expected_pa:x}"

    def test_megapage_ppn_misaligned_is_invalid(self, ram_ctx):
        """2 MiB 超级页要求 PPN[0] 为 0, 低 9 位非 0 时该页表项无效.

        RISC-V 特权规范 §4.3.1: 超级页的页表项中 PPN 的低位必须为 0, 否则该
        页表项无效. 旧实现接受 PPN=0xABCD0 这类取值并与 vpn[0] 拼接, 得到规范
        之外的物理地址.
        """
        ram, read_fn, write_fn = ram_ctx

        root_ppn = 1
        l1_pte = PTE()
        l1_pte.v = True
        l1_pte.ppn = 2
        self._write_pte(ram, write_fn, (1 << PAGE_SHIFT), l1_pte)

        l2_pte = PTE()
        l2_pte.v = True
        l2_pte.r = True
        l2_pte.ppn = 0xABCD0  # 低 9 位非 0
        self._write_pte(ram, write_fn, (2 << PAGE_SHIFT), l2_pte)

        satp = (SATP_MODE_SV39 << 60) | root_ppn
        # VA: vpn[0]=0xAB, offset=0xCDE
        va = (0xAB << 12) | 0xCDE
        ok, _pa, _perm = translate_va(va, satp, read_fn)
        assert not ok, "PPN 低 9 位非 0 的 2 MiB 超级页必须按缺页处理"

    def test_megapage_ppn_bit9_preserved(self, ram_ctx):
        """2 MiB 大页 PPN bit 9 必须保留: 它是物理地址的有效位.

        2026-07-02 修复: 掩码从 10-bit (∼0x3FF) 改为 9-bit (∼0x1FF),
        避免清零 PPN bit 9 导致翻译到错误的物理地址.
        真实场景: Linux Sv39 映射 VA=0xffffffff80000000 -> PA=0x80200000,
        PPN=0x80200 (bit 9=1), 被旧掩码清零后 PA 落到固件区 0x80000000.
        """
        ram, read_fn, write_fn = ram_ctx

        root_ppn = 1
        l1_pte = PTE()
        l1_pte.v = True
        l1_pte.ppn = 2
        self._write_pte(ram, write_fn, (1 << PAGE_SHIFT), l1_pte)

        # 使用真实场景中的 PPN 值: bit 9=1, bits[8:0]=0
        mega_ppn = 0x80200
        l2_pte = PTE()
        l2_pte.v = True
        l2_pte.r = True
        l2_pte.ppn = mega_ppn
        self._write_pte(ram, write_fn, (2 << PAGE_SHIFT), l2_pte)

        satp = (SATP_MODE_SV39 << 60) | root_ppn
        # VA: vpn[0]=1 (匹配 Linux 启动场景), offset=0x4c
        va = (1 << 12) | 0x4C
        ok, pa, _perm = translate_va(va, satp, read_fn)
        assert ok, "大页翻译应成功"
        # 正确: PPN bit 9 保留, PPN[8:0] -> vpn[0]=0x1
        expected_pa = ((mega_ppn & 0xFFFFFFFFFFFE00) | 0x1) << 12 | 0x4C
        assert pa == expected_pa, f"PA=0x{pa:x}, expected=0x{expected_pa:x}"
        old_buggy_pa = ((mega_ppn & 0xFFFFFFFFFFFC00) | 0x1) << 12 | 0x4C
        assert pa != old_buggy_pa, (
            f"掩码仍然错用 10-bit (~0x3FF)! PA=0x{pa:x}"
            f" 不应等于旧值 0x{old_buggy_pa:x}"
        )

    ROOT_PPN = 1
    GIGA_LEAF_PPN = 0x80000

    def _write_1gib_root_leaf(self, write_fn, va: int):
        """在根页表写入覆盖 *va* 的 1 GiB 身份映射叶子项."""
        root_pte = PTE()
        root_pte.v = True
        root_pte.r = True
        root_pte.w = True
        root_pte.x = True
        root_pte.ppn = self.GIGA_LEAF_PPN
        idx = (va >> 30) & 0x1FF
        write_fn(
            (1 << PAGE_SHIFT) + idx * 8,
            root_pte.to_int().to_bytes(8, "little"),
        )

    def _assert_1gib_translation(self, read_fn):
        """校验 1 GiB 页的页号合成与物理地址."""
        va = 0x8000_1234
        ok, ppn, perm, page_size = sv39_walk(self.ROOT_PPN, va, read_fn)
        assert ok, "根页表的叶子项应作为 1 GiB 页翻译"
        assert page_size == 1024 * 1024 * 1024
        # PPN[17:0] 取 VA[29:12], 本例为 0x00001
        assert ppn == 0x80001, f"PPN=0x{ppn:x}, 应为 0x80001"
        assert perm == PTE_R | PTE_W | PTE_X

        satp = (SATP_MODE_SV39 << 60) | self.ROOT_PPN
        ok, pa, _ = translate_va(va, satp, read_fn)
        assert ok, "经 translate_va 的 1 GiB 页翻译应成功"
        assert pa == 0x8000_1234, f"PA=0x{pa:x}, 应为 0x8000_1234"
        # 按 4 KiB 页处理时 vpn0 被丢弃, 得到不同的物理地址
        assert pa != 0x8000_0234, "1 GiB 页的 vpn0 必须参与合成"

        # 同一 1 GiB 页内 vpn1 非零的地址
        ok, pa_hi, _ = translate_va(0x8020_1234, satp, read_fn)
        assert ok
        assert pa_hi == 0x8020_1234, f"PA=0x{pa_hi:x}, 应为 0x8020_1234"

    def test_root_leaf_is_1gib_page(self, ram_ctx):
        """根页表的叶子项对应 1 GiB 页, 其 PPN[17:0] 取自 VA[29:12].

        修复前根页表项只接受指向下一级的指针, 带 R 或 X 的根页表项被判为无效,
        受调试程序在 satp 生效后的首次取指投递 InstrPageFault.
        """
        _, read_fn, write_fn = ram_ctx
        self._write_1gib_root_leaf(write_fn, 0x8000_1234)
        self._assert_1gib_translation(read_fn)

    def test_bare_mode(self, ram_ctx):
        """Bare 模式: VA 即 PA, 不做翻译."""
        _, read_fn, _ = ram_ctx
        satp = SATP_MODE_BARE << 60
        ok, pa, _perm = translate_va(0xDEADBEEF, satp, read_fn)
        assert ok
        assert pa == 0xDEADBEEF

    def test_invalid_vpn_miss(self, ram_ctx):
        """VPN 对应 PTE 无效时应失败."""
        ram, read_fn, write_fn = ram_ctx

        # 根页表存在但对应的 PTE 无效 (V=0)
        root_ppn = 1
        invalid_pte = PTE()  # v=False
        self._write_pte(ram, write_fn, (1 << PAGE_SHIFT), invalid_pte)

        satp = (SATP_MODE_SV39 << 60) | root_ppn
        ok, pa, _perm = translate_va(0x0, satp, read_fn)
        assert not ok, "无效 PTE 应导致翻译失败"

    def test_unsupported_mode_fails(self, ram_ctx):
        """未实现的模式 (如 Sv48) 应返回失败."""
        _, read_fn, _ = ram_ctx
        satp = (SATP_MODE_SV39 + 1) << 60  # 无效/未支持的模式
        ok, pa, _perm = translate_va(0x0, satp, read_fn)
        assert not ok


class TestSv39AccessedDirty:
    """页表遍历按访问类型置位 A 位与 D 位.

    三级页表: 根页表 PPN=1, 二级 PPN=2, 三级 PPN=3, 叶子映射 PPN=0x40.
    各级页表项初始不带 A 位与 D 位.
    """

    ROOT_PPN = 1
    L1_PPN = 2
    L2_PPN = 3
    LEAF_PPN = 0x40
    VA = 0x1000

    # 各级页表项的物理地址
    ROOT_PTE = 1 << PAGE_SHIFT
    L1_PTE = 2 << PAGE_SHIFT
    L2_PTE = (3 << PAGE_SHIFT) + ((VA >> 12) & 0x1FF) * 8

    @pytest.fixture
    def ram_ctx(self):
        ram, read_fn, write_fn = make_test_ram()
        put = lambda pa, raw: write_fn(pa, raw.to_bytes(8, "little"))
        put(self.ROOT_PTE, (self.L1_PPN << 10) | PTE_V)
        put(self.L1_PTE, (self.L2_PPN << 10) | PTE_V)
        leaf = (self.LEAF_PPN << 10) | PTE_V | PTE_R | PTE_W
        put(self.L2_PTE, leaf)
        satp = (SATP_MODE_SV39 << 60) | self.ROOT_PPN
        return satp, read_fn, write_fn

    def _raw(self, read_fn, pa: int) -> int:
        return int.from_bytes(read_fn(pa, 8), "little")

    def test_read_sets_accessed_on_leaf_only(self, ram_ctx):
        """读取访问只在叶子级置位 A 位, 指针级页表项保持不变.

        非叶页表项的 D、A 与 U 位是保留位, 必须为 0; 置位后该页表项按
        规范即为无效, 下一次遍历会把它当作缺页.
        """
        satp, read_fn, write_fn = ram_ctx
        pointer_ptes = (self.ROOT_PTE, self.L1_PTE)
        roots = {pa: self._raw(read_fn, pa) for pa in pointer_ptes}
        ok, _pa, _perm = translate_va(self.VA, satp, read_fn, write_fn)
        assert ok
        for pa, before in roots.items():
            now = self._raw(read_fn, pa)
            assert now == before, f"{pa:#x} 为指针级页表项, 不得置位保留位"
        leaf = self._raw(read_fn, self.L2_PTE)
        assert leaf & PTE_A, "叶子页表项应置位 A 位"
        assert not leaf & PTE_D, "读取访问不应置位叶子页表项的 D 位"

    def test_write_sets_dirty_on_leaf_only(self, ram_ctx):
        """写访问只在叶子级置位 A 位与 D 位."""
        satp, read_fn, write_fn = ram_ctx
        pointer_ptes = (self.ROOT_PTE, self.L1_PTE)
        roots = {pa: self._raw(read_fn, pa) for pa in pointer_ptes}
        ok, _pa, _perm = translate_va(
            self.VA, satp, read_fn, write_fn, PageWalkAccess(is_write=True)
        )
        assert ok
        for pa, before in roots.items():
            now = self._raw(read_fn, pa)
            assert now == before, f"{pa:#x} 为指针级页表项, 不得置位保留位"
        leaf = self._raw(read_fn, self.L2_PTE)
        assert leaf & PTE_A and leaf & PTE_D, "叶子页表项应同时置位 A 位与 D 位"

    def test_nonleaf_accessed_bit_makes_entry_invalid(self, ram_ctx):
        """非叶页表项置位 A 位后按缺页处理."""
        satp, read_fn, write_fn = ram_ctx
        raw = self._raw(read_fn, self.ROOT_PTE) | PTE_A
        write_fn(self.ROOT_PTE, raw.to_bytes(8, "little"))
        ok, _pa, _perm = translate_va(self.VA, satp, read_fn, write_fn)
        assert not ok, "非叶页表项的保留位被置位时必须按缺页处理"

    def test_reserved_high_bits_make_entry_invalid(self, ram_ctx):
        """页表项位 [63:54] 为保留位, 置位后按缺页处理."""
        satp, read_fn, write_fn = ram_ctx
        raw = self._raw(read_fn, self.L2_PTE) | (1 << 63)
        write_fn(self.L2_PTE, raw.to_bytes(8, "little"))
        ok, _pa, _perm = translate_va(self.VA, satp, read_fn, write_fn)
        assert not ok, "保留位被置位的页表项必须按缺页处理"

    def test_misaligned_megapage_ppn_makes_entry_invalid(self, ram_ctx):
        """2 MiB 超级页的 PPN[0] 非 0 时该页表项无效."""
        _satp, read_fn, write_fn = ram_ctx
        megapage = (0x4001 << 10) | PTE_V | PTE_R | PTE_W
        write_fn(self.L1_PTE, megapage.to_bytes(8, "little"))
        satp = (SATP_MODE_SV39 << 60) | self.ROOT_PPN
        ok, _pa, _perm = translate_va(self.VA, satp, read_fn, write_fn)
        assert not ok, "PPN 低 9 位非 0 的 2 MiB 超级页必须按缺页处理"

    def test_without_writer_leaves_ad_clear(self, ram_ctx):
        """不提供写回调时不置位 A 位与 D 位 (调试器的只读查询路径)."""
        satp, read_fn, _write_fn = ram_ctx
        ok, _pa, _perm = translate_va(
            self.VA, satp, read_fn, access=PageWalkAccess(is_write=True)
        )
        assert ok
        for pa in (self.ROOT_PTE, self.L1_PTE, self.L2_PTE):
            raw = self._raw(read_fn, pa)
            assert not raw & (PTE_A | PTE_D)

    def test_read_without_svadu_does_not_set_accessed(self, ram_ctx):
        """未声明 Svadu 时读取 A=0 的页按缺页处理, 且不置位 A."""
        satp, read_fn, write_fn = ram_ctx
        ok, _pa, _perm = translate_va(
            self.VA,
            satp,
            read_fn,
            write_fn,
            PageWalkAccess(ad_update=reject_ad_update),
        )
        assert not ok, "A=0 must page fault without Svadu"
        leaf = self._raw(read_fn, self.L2_PTE)
        assert not leaf & PTE_A, "the walk must not set A without Svadu"

    def test_write_without_svadu_does_not_set_dirty(self, ram_ctx):
        """未声明 Svadu 时写 D=0 的页按缺页处理, 且不置位 D."""
        satp, read_fn, write_fn = ram_ctx
        raw = self._raw(read_fn, self.L2_PTE) | PTE_A
        write_fn(self.L2_PTE, raw.to_bytes(8, "little"))
        ok, _pa, _perm = translate_va(
            self.VA,
            satp,
            read_fn,
            write_fn,
            PageWalkAccess(is_write=True, ad_update=reject_ad_update),
        )
        assert not ok, "a clean page must fault on a store without Svadu"
        leaf = self._raw(read_fn, self.L2_PTE)
        assert leaf & PTE_A and not leaf & PTE_D

    def test_existing_a_bit_not_rewritten(self, ram_ctx):
        """A 位已置位的叶子页表项不产生写入."""
        satp, read_fn, write_fn = ram_ctx
        raw = self._raw(read_fn, self.L2_PTE) | PTE_A
        write_fn(self.L2_PTE, raw.to_bytes(8, "little"))

        written: list[tuple[int, bytes]] = []
        ok, _pa, _perm = translate_va(
            self.VA, satp, read_fn, lambda pa, data: written.append((pa, data))
        )
        assert ok
        assert written == [], "A 位已置位时不应写入页表"

    def test_megapage_leaf_gets_dirty_on_write(self, ram_ctx):
        """2 MiB 叶子页在写访问时置位 A 位与 D 位."""
        _ram, read_fn, write_fn = make_test_ram()
        put = lambda pa, raw: write_fn(pa, raw.to_bytes(8, "little"))
        put(self.ROOT_PTE, (self.L1_PPN << 10) | PTE_V)
        megapage = (0x4000 << 10) | PTE_V | PTE_R | PTE_W
        put(self.L1_PTE, megapage)
        satp = (SATP_MODE_SV39 << 60) | self.ROOT_PPN

        ok, _pa, _perm = translate_va(
            self.VA, satp, read_fn, write_fn, PageWalkAccess(is_write=True)
        )
        assert ok
        raw = self._raw(read_fn, self.L1_PTE)
        assert raw & PTE_A and raw & PTE_D


class TestMemAccessMode:
    def test_enum_values(self):
        modes = list(MemAccessMode)
        assert len(modes) == 4
        names = {m.name for m in modes}
        assert names == {"None", "SV32", "SV39", "SV48"}


class TestHartMMUIntegration:
    """验证 hart 设置 satp 后 translate_addr 和 mem_read 的正确性.

    此套用例覆盖从 VA 到 PA 的完整链路:
      TLB 查找、sv39_walk、PTE 读取、物理内存访问.
    """

    RAM_BASE = 0x80000000
    RAM_SIZE = 4 * 1024 * 1024  # 4 MiB

    @pytest.fixture
    def hart(self) -> HartWithRegs:
        h = HartWithRegs(id=0)
        bus = Bus(ram_size=self.RAM_SIZE, ram_base=self.RAM_BASE)
        h.mem_read_phy = bus.read
        h.mem_write_phy = bus.write
        h.bus = bus
        h.pc = self.RAM_BASE
        h.mode = RiscvMode.S  # S-mode: 走 MMU 翻译 (非 M 模式)
        # 页表遍历的隐式读同样经过 PMP 检查, S 模式没有匹配条目时一律拒绝.
        # 条目 0 取 NAPOT 覆盖整个地址空间, 权限为 R/W/X.
        h.csrs["pmpcfg0"].val = 0x1F
        h.csrs["pmpaddr0"].val = 0x003F_FFFF_FFFF_FFFF
        return h

    @staticmethod
    def _encode_ppn(ppn: int) -> int:
        """RISC-V 标准连续 PPN 编码: PTE[53:10] = PPN[43:0]."""
        val = 0
        val |= (ppn & 0x3FF) << 10  # PPN[9:0] -> bits[19:10]
        val |= ((ppn >> 10) & 0x1FF) << 20  # PPN[18:10] -> bits[28:20]
        val |= ((ppn >> 19) & 0x1FFFFFFF) << 29  # PPN[43:19] -> bits[53:29]
        return val

    @staticmethod
    def _make_4kib_pte(flags: int, ppn: int) -> int:
        """构造 4 KiB 叶 PTE 值."""
        return (
            flags
            | PTE_V
            | PTE_A
            | PTE_D
            | TestHartMMUIntegration._encode_ppn(ppn)
        )

    @staticmethod
    def _make_pointer_pte(next_ppn: int) -> int:
        """构造中间表指针 PTE (V=1, R=W=X=0)."""
        return PTE_V | TestHartMMUIntegration._encode_ppn(next_ppn)

    @staticmethod
    def _make_2mib_megapage_pte(flags: int, ppn: int) -> int:
        """构造 2 MiB 大页 PTE, 其中 R 或 X 置位则为叶节点."""
        return (
            flags
            | PTE_V
            | PTE_A
            | PTE_D
            | TestHartMMUIntegration._encode_ppn(ppn)
        )

    def _write_pte(self, hart: HartWithRegs, pa: int, value: int) -> None:
        """向物理地址写入一个 PTE (8 字节 LE)."""
        assert hart.mem_write_phy is not None
        hart.mem_write_phy(pa, value.to_bytes(8, "little"))

    def test_identity_4kib_read_after_satp(self, hart):
        """satp 使能后, 4 KiB identity 映射 VA 能读到预期数据."""
        root_pa = self.RAM_BASE + 0x1000
        l2_pa = self.RAM_BASE + 0x2000
        l3_pa = self.RAM_BASE + 0x3000
        root_ppn = root_pa >> 12
        l2_ppn = l2_pa >> 12
        l3_ppn = l3_pa >> 12

        # VA=0x80000000 得到 vpn[2]=2, 在 root[2] 指向二级页表
        self._write_pte(hart, root_pa + 2 * 8, self._make_pointer_pte(l2_ppn))
        # VPN[1]=0 时二级页表[0] 指向三级页表
        self._write_pte(hart, l2_pa + 0 * 8, self._make_pointer_pte(l3_ppn))
        # VPN[0]=0 时三级页表[0] 为叶, identity:
        # VA=0x80000000 映射到 PA=0x80000000
        ram_ppn = self.RAM_BASE >> 12
        self._write_pte(
            hart,
            l3_pa + 0 * 8,
            self._make_4kib_pte(PTE_R | PTE_W | PTE_X, ram_ppn),
        )

        # 写入魔数到物理地址
        magic = b"\xde\xad\xbe\xef\xca\xfe\xba\xbe"
        hart.mem_write_phy(self.RAM_BASE, magic)

        # 使能 Sv39
        hart.satp_val = (SATP_MODE_SV39 << 60) | root_ppn
        assert hart.mmu_mode == SATP_MODE_SV39

        ok, pa = hart.translate_addr(self.RAM_BASE)
        assert ok, "identity 4 KiB 页应翻译成功"
        assert pa == self.RAM_BASE, f"PA=0x{pa:x}, 期望=0x{self.RAM_BASE:x}"

        ok2, pa2 = hart.translate_addr(self.RAM_BASE)
        assert ok2 and pa2 == self.RAM_BASE

        data = hart.mem_read_phy(pa, 8)
        assert data == magic, f"读到 0x{data.hex()}, 期望 0x{magic.hex()}"

    def test_identity_4kib_translate_only(self, hart):
        """仅测试 translate_addr, 不涉及 PMP/PMA."""
        root_pa = self.RAM_BASE
        root_ppn = root_pa >> 12

        # L3 在 root_pa + 0x1000
        l3_pa = root_pa + 0x1000
        l3_ppn = l3_pa >> 12

        # root[0] -> L3 叶 (VA=0x00000000)
        self._write_pte(hart, root_pa + 0 * 8, self._make_pointer_pte(l3_ppn))
        # L3[0] -> PA=0x80000000
        self._write_pte(
            hart,
            l3_pa + 0 * 8,
            self._make_4kib_pte(PTE_R | PTE_W, 0x80000),
        )

        hart.satp_val = (SATP_MODE_SV39 << 60) | root_ppn

        ok, pa = hart.translate_addr(0x0)
        assert ok, "translate_addr 应成功"
        assert pa == 0x80000000, f"PA=0x{pa:x}"

    def test_identity_2mib_megapage_translate(self, hart):
        """2 MiB 大页 identity 映射: root[2] 指向二级页表[0] 的大页."""
        root_pa = self.RAM_BASE + 0x1000
        l2_pa = self.RAM_BASE + 0x2000
        root_ppn = root_pa >> 12
        l2_ppn = l2_pa >> 12

        # root[2] 指向二级页表, VA=0x80000000 得到 vpn[2]=2
        self._write_pte(hart, root_pa + 2 * 8, self._make_pointer_pte(l2_ppn))
        # L2[0] mega page: identity VA=0x80000000 -> PA=0x80000000
        # PPN 的高位部分: 0x80000000 >> 12 = 0x80000
        self._write_pte(
            hart,
            l2_pa + 0 * 8,
            self._make_2mib_megapage_pte(PTE_R | PTE_W | PTE_X, 0x80000),
        )

        hart.satp_val = (SATP_MODE_SV39 << 60) | root_ppn

        # VA 0x80000000 应翻译到 PA 0x80000000
        ok, pa = hart.translate_addr(0x80000000)
        assert ok, "2 MiB mega page 应翻译成功"
        assert pa == 0x80000000, f"PA=0x{pa:x}"

    def test_2mib_megapage_offset_preserved(self, hart):
        """2 MiB 大页内偏移正确传递."""
        root_pa = self.RAM_BASE
        root_ppn = root_pa >> 12
        l2_pa = root_pa + 0x1000
        l2_ppn = l2_pa >> 12

        # root[0] 指向二级页表, 覆盖 VA 低 1 GiB
        self._write_pte(hart, root_pa + 0 * 8, self._make_pointer_pte(l2_ppn))
        # 二级页表大页把 VA[0, 2MiB) 映射到 PA[0x200_0000, 0x220_0000).
        # 超级页的 PPN 低 9 位必须为 0, 故起始页号为 0x2000.
        self._write_pte(
            hart,
            l2_pa + 0 * 8,
            self._make_2mib_megapage_pte(PTE_R | PTE_W, 0x2000),
        )

        hart.satp_val = (SATP_MODE_SV39 << 60) | root_ppn

        # VA=0x1A000 -> offset 0xA000, PA 应 = 0x200_0000 + 0x1A000
        ok, pa = hart.translate_addr(0x1A000)
        assert ok
        assert pa == 0x201_A000, f"PA=0x{pa:x} (大页内偏移应保留)"

    def test_tlb_miss_then_hit(self, hart):
        """首次翻译 TLB miss 时执行 sv39_walk 并插入 TLB; 再次命中."""
        root_pa = self.RAM_BASE
        root_ppn = root_pa >> 12
        l2_pa = root_pa + 0x1000
        l2_ppn = l2_pa >> 12

        self._write_pte(hart, root_pa + 0 * 8, self._make_pointer_pte(l2_ppn))
        self._write_pte(
            hart,
            l2_pa + 0 * 8,
            self._make_2mib_megapage_pte(PTE_R | PTE_W, 0x2000),
        )

        hart.satp_val = (SATP_MODE_SV39 << 60) | root_ppn

        assert len(hart.dtlb) == 0, "初始 TLB 应为空"

        # 首次: miss -> walk -> insert
        ok, _ = hart.translate_addr(0x1000)
        assert ok
        assert len(hart.dtlb) == 1, "首次翻译后 TLB 应有 1 条"

        ok2, _ = hart.translate_addr(0x1000)
        assert ok2
        assert len(hart.dtlb) == 1, "TLB 命中不应增加条目"

    def test_sfence_vma_flushes_both_tlbs(self, hart):
        """SFENCE.VMA 应清空 itlb 和 dtlb."""
        root_pa = self.RAM_BASE
        root_ppn = root_pa >> 12
        l2_pa = root_pa + 0x1000
        l2_ppn = l2_pa >> 12

        self._write_pte(hart, root_pa + 0 * 8, self._make_pointer_pte(l2_ppn))
        self._write_pte(
            hart,
            l2_pa + 0 * 8,
            self._make_2mib_megapage_pte(PTE_R | PTE_W | PTE_X, 0x2000),
        )

        hart.satp_val = (SATP_MODE_SV39 << 60) | root_ppn

        # 填充 DTLB
        hart.translate_addr(0x1000)
        assert len(hart.dtlb) == 1

        # SFENCE.VMA 全刷新
        hart.itlb.flush_all()
        hart.dtlb.flush_all()
        assert len(hart.dtlb) == 0
        assert len(hart.itlb) == 0

    def test_bare_mode_passthrough(self, hart):
        """Bare 模式 (satp.mode=0): VA 即 PA, 不走页表."""
        hart.satp_val = SATP_MODE_BARE << 60
        assert hart.mmu_mode == 0

        ok, pa = hart.translate_addr(0x80001000)
        assert ok
        assert pa == 0x80001000

    def test_mmode_bypass_mmu(self, hart):
        """M 模式始终使用 Bare 翻译 (MPRV=0 时)."""
        root_pa = self.RAM_BASE
        root_ppn = root_pa >> 12

        # 建一个页表但 M 模式不应走它
        self._write_pte(
            hart, root_pa + 0 * 8, self._make_pointer_pte(0)
        )  # 无效

        hart.satp_val = (SATP_MODE_SV39 << 60) | root_ppn
        hart.mode = RiscvMode.M  # 切换到 M 模式

        ok, pa = hart.translate_addr(0x80001000)
        assert ok
        assert pa == 0x80001000, "M 模式应绕过 MMU"

    def test_invalid_pte_causes_translation_failure(self, hart):
        """无效 PTE (V=0) 导致 translate_addr 失败."""
        root_pa = self.RAM_BASE
        root_ppn = root_pa >> 12

        # root[0] = 0 (V=0) -> 无效
        self._write_pte(hart, root_pa + 0 * 8, 0)

        hart.satp_val = (SATP_MODE_SV39 << 60) | root_ppn

        ok, pa = hart.translate_addr(0x0)
        assert not ok, "无效 PTE 应导致翻译失败"

    def test_walk_past_valid_range_fails(self, hart):
        """页表遍历中途 V=0 应失败."""
        root_pa = self.RAM_BASE
        root_ppn = root_pa >> 12
        l2_pa = root_pa + 0x1000
        l2_ppn = l2_pa >> 12

        # root[0] 指向二级页表, 有效指针
        self._write_pte(hart, root_pa + 0 * 8, self._make_pointer_pte(l2_ppn))
        self._write_pte(hart, l2_pa + 0 * 8, 0)

        hart.satp_val = (SATP_MODE_SV39 << 60) | root_ppn

        ok, pa = hart.translate_addr(0x0)
        assert not ok, "中间表 V=0 应导致失败"

    def test_asid_ignored_in_sv39_walk(self, hart):
        """ASID 非零不影响地址翻译, ASID 仅用于 TLB 标记匹配."""
        root_pa = self.RAM_BASE
        root_ppn = root_pa >> 12
        l2_pa = root_pa + 0x1000
        l2_ppn = l2_pa >> 12

        self._write_pte(hart, root_pa + 0 * 8, self._make_pointer_pte(l2_ppn))
        # 2 MiB mega: PPN=0x800 -> PPN[43:9]=4, PA base=0x800000
        self._write_pte(
            hart,
            l2_pa + 0 * 8,
            self._make_2mib_megapage_pte(PTE_R | PTE_W, 0x800),
        )

        hart.satp_val = (SATP_MODE_SV39 << 60) | (0xAB << 44) | root_ppn
        assert hart.mmu_mode == SATP_MODE_SV39

        # VA=0x0 -> vpn[0]=0, mega PPN[9:0]=0 -> PA=0x800000
        ok, pa = hart.translate_addr(0x0)
        assert ok and pa == 0x800000, f"PA=0x{pa:x}, ASID 不影响页表遍历"


def _sfence_vma(rs1: int, rs2: int = 0) -> int:
    """编码 SFENCE.VMA x0, x0 形式, rs1 / rs2 为操作数寄存器号."""
    return (0b0001001 << 25) | (rs2 << 20) | (rs1 << 15) | 0x73


class TestSfenceBroadcast:
    """SFENCE.VMA 刷新再次发起 hart 以及全部 hart 的 TLB."""

    @staticmethod
    def _make_pair():
        h0 = Hart(id=0)
        h1 = Hart(id=1)
        h0.all_harts = [h0, h1]
        return h0, h1

    @staticmethod
    def _fill(hart, vpns: tuple[int, ...]) -> None:
        for vpn in vpns:
            hart.itlb.insert(vpn, 0x1000, PTE_R | PTE_W | PTE_X)
            hart.dtlb.insert(vpn, 0x1000, PTE_R | PTE_W | PTE_X)

    def test_flush_all_reaches_every_hart(self):
        """rs1=x0 时清空全部 hart 的全部条目."""
        h0, h1 = self._make_pair()
        self._fill(h0, (1, 2))
        self._fill(h1, (1, 2))

        h0.exec_instr(_sfence_vma(0))

        for h in (h0, h1):
            assert len(h.itlb) == 0
            assert len(h.dtlb) == 0

    def test_single_vpn_flush_keeps_other_entries(self):
        """rs1 非零时仅清除该 VA 对应页号, 其余条目保留."""
        h0, h1 = self._make_pair()
        self._fill(h0, (2, 3))
        self._fill(h1, (2, 3))

        h0.gprs[5] = 0x2000  # 页号 2
        h0.exec_instr(_sfence_vma(5))

        for h in (h0, h1):
            assert not h.itlb.lookup(2)[0]
            assert not h.dtlb.lookup(2)[0]
            assert h.itlb.lookup(3)[0]
            assert h.dtlb.lookup(3)[0]


class TestSatpAsidHardwiredZero:
    """satp.ASID bits[59:44] 必须写入即被清零, 即 WARL 读回 0.

    TLB 在 Python 与 Rust 批量引擎中的查找均不带 ASID 标签。旧行为
    原样存储 ASID, 于是 Linux 探测到 ASID 支持并启用 ASID 分配器, 上下文
    切换仅改写 satp.ASID 而不执行 sfence.vma, 前一地址空间的 TLB 表项
    残留命中, 用户进程读脏数据而 SIGSEGV, 实测 ls 崩于 ld.so, 现场
    satp=0x8000100000082f1b 即 ASID=1 证明分配器已激活。
    """

    # Linux ASID 探测写法: ASID 全 1; PPN 取现场值 0x82f1b
    PROBE = (8 << 60) | (0xFFFF << 44) | 0x82F1B
    EXPECT = (8 << 60) | 0x82F1B

    def test_setter_masks_asid(self):
        """satp_val setter 写入全 1 ASID, 读回 ASID=0 且 MODE/PPN 保留."""
        h = HartWithRegs(id=0)
        h.satp_val = self.PROBE
        assert h.satp_val == self.EXPECT
        assert h.satp_val != self.PROBE, "旧行为 (ASID 原样存储) 不得重现"
        assert h.mmu_mode == 8
        assert h.satp_ppn == 0x82F1B

    def test_write_csr_masks_asid(self):
        """csrw satp 路径 (write_csr) 同样清零 ASID."""
        h = HartWithRegs(id=0)
        h.mode = RiscvMode.M
        h.write_csr(0x180, self.PROBE)
        assert h.satp_val == self.EXPECT
        assert h.mmu_mode == 8

    def test_nonzero_asid_field_from_live_session(self):
        """现场触发值 0x8000100000082f1b (ASID=1) 写入后 ASID 归零."""
        h = HartWithRegs(id=0)
        h.satp_val = 0x8000_1000_0008_2F1B
        assert h.satp_val == 0x8000_0000_0008_2F1B


class TestSatpIsolation:
    """satp 是 per-hart CSR: Hart 0 写 satp 不影响 Hart 1."""

    def test_satp_independent_per_hart(self):
        bus = Bus(ram_base=0x80000000, ram_size=128 * 1024 * 1024)
        clint = CLINT(harts_num=2)
        h0 = make_hart(0, bus, clint, make_pmp())
        h1 = make_hart(1, bus, clint, make_pmp())

        assert h0.satp_val == 0 and h1.satp_val == 0

        h0.satp_val = 0x8000000000080000  # Sv39
        assert h0._mmu_mode == 8
        assert h1.satp_val == 0, f"H1 satp={h1.satp_val:#x}, 应为 0"
        assert h1._mmu_mode == 0, f"H1 _mmu_mode={h1._mmu_mode}, 应为 0"

    def test_satp_native_roundtrip(self):
        """Rust batch marshall/unmarshall 后 satp 不串扰."""
        cfg = PlatformConfig(
            harts_num=2,
            ram_base=0x80000000,
            ram_size=128 * 1024 * 1024,
        )
        emu = Emulator(cfg)
        h0, h1 = emu.harts
        h0.satp_val = 0x8000000000080000
        emu.step()
        assert h1.satp_val == 0, f"Rust roundtrip H1 satp={h1.satp_val:#x}"

    def test_mmu_mode_cache_independent(self):
        bus = Bus(ram_base=0x80000000, ram_size=128 * 1024 * 1024)
        clint = CLINT(harts_num=2)
        h0 = make_hart(0, bus, clint, make_pmp())
        h1 = make_hart(1, bus, clint, make_pmp())

        h0.satp_val = 0x8000000000080000
        h1.satp_val = 0
        assert h0._mmu_mode == 8 and h1._mmu_mode == 0

        h0.satp_val = 0  # 改回 Bare
        assert h1._mmu_mode == 0, "H1 _mmu_mode 被 H0 修改污染了"


class TestSv39TwoStage:
    """Sv39 两阶段翻译: VS-stage 与 G-stage 组合."""

    def _write(self, write_fn, addr: int, pte: PTE) -> None:
        write_fn(addr, pte.to_int().to_bytes(8, "little"))

    def _pointer(self, write_fn, addr: int, ppn: int) -> None:
        pte = PTE()
        pte.v = True
        pte.ppn = ppn
        self._write(write_fn, addr, pte)

    def _leaf(
        self,
        write_fn,
        addr: int,
        ppn: int,
        flags: tuple[bool, bool, bool],
    ) -> None:
        r, w, x = flags
        pte = PTE()
        pte.v = True
        pte.r = r
        pte.w = w
        pte.x = x
        pte.a = True
        pte.d = True
        pte.ppn = ppn
        self._write(write_fn, addr, pte)

    def _build(self, write_fn) -> None:
        # VS-stage 页表位于 GPA 0x1000/0x2000/0x3000, 物理页为 0x4000/
        # 0x5000/0x6000; VA 0x1ABC 映射到 GPA 0x80ABC (PPN 0x80).
        self._pointer(write_fn, 0x4000, 2)
        self._pointer(write_fn, 0x5000, 3)
        self._leaf(write_fn, 0x6000 + 1 * 8, 0x80, (True, True, True))
        # G-stage: 根 0x10000 -> L2 0x11000 -> L3 0x12000.
        self._pointer(write_fn, 0x10000, 0x11)
        self._pointer(write_fn, 0x11000, 0x12)
        # VS 页表页 0x1000/0x2000/0x3000 -> 物理页 0x4000/0x5000/0x6000.
        self._leaf(write_fn, 0x12000 + 1 * 8, 4, (True, False, False))
        self._leaf(write_fn, 0x12000 + 2 * 8, 5, (True, False, False))
        self._leaf(write_fn, 0x12000 + 3 * 8, 6, (True, False, False))
        # 目标 GPA 0x80ABC -> PA 0x180ABC (PPN 0x180).
        self._leaf(write_fn, 0x12000 + 0x80 * 8, 0x180, (True, False, True))

    def test_two_stage_combines_permissions_and_pa(self) -> None:
        _, read_fn, write_fn = make_test_ram()
        self._build(write_fn)
        result = sv39_two_stage_translate(
            TwoStageRoots(vs_root_ppn=1, g_root_ppn=0x10),
            0x1ABC,
            read_fn,
        )
        assert result.is_success
        assert result.pa == 0x180ABC
        assert result.page_size == 0x1000
        assert result.vs_perm & PTE_R and result.vs_perm & PTE_W
        assert result.g_perm & PTE_X and not result.g_perm & PTE_W
        assert result.perm & PTE_R and result.perm & PTE_X
        assert not result.perm & PTE_W

    def test_two_stage_fails_when_g_stage_leaf_is_invalid(self) -> None:
        _, read_fn, write_fn = make_test_ram()
        self._build(write_fn)
        write_fn(0x12000 + 0x80 * 8, b"\x00" * 8)
        result = sv39_two_stage_translate(
            TwoStageRoots(vs_root_ppn=1, g_root_ppn=0x10),
            0x1ABC,
            read_fn,
        )
        assert not result.is_success
        assert result.is_g_stage_fault
        assert not result.is_implicit_fault
        assert result.gpa == 0x80ABC

    def test_implicit_g_stage_fault_on_vs_pte_load(self) -> None:
        """VS-stage 页表页的 G-stage 映射缺失时记录故障页表项 GPA."""
        _, read_fn, write_fn = make_test_ram()
        self._build(write_fn)
        # 清除 VS 根页表页 (GPA 0x1000) 的 G-stage 映射.
        write_fn(0x12000 + 1 * 8, b"\x00" * 8)
        result = sv39_two_stage_translate(
            TwoStageRoots(vs_root_ppn=1, g_root_ppn=0x10),
            0x1ABC,
            read_fn,
        )
        assert not result.is_success
        assert result.is_g_stage_fault
        assert result.is_implicit_fault
        assert result.gpa == 0x1000


class TestHartTwoStageTranslation:
    """hart 集成: vsatp/hgatp 两阶段翻译、TLB 标记与故障阶段区分."""

    RAM_BASE = 0x80000000
    RAM_SIZE = 4 * 1024 * 1024
    VA = 0x1000
    GPA = 0x8000_0000
    PA = 0x8002_0000

    @pytest.fixture
    def hart(self) -> HartWithRegs:
        h = HartWithRegs(id=0)
        bus = Bus(ram_size=self.RAM_SIZE, ram_base=self.RAM_BASE)
        h.mem_read_phy = bus.read
        h.mem_write_phy = bus.write
        h.bus = bus
        h.pc = self.RAM_BASE
        h.mode = RiscvMode.S
        h.csrs["pmpcfg0"].val = 0x1F
        h.csrs["pmpaddr0"].val = 0x003F_FFFF_FFFF_FFFF
        return h

    @staticmethod
    def _encode_ppn(ppn: int) -> int:
        return (
            (ppn & 0x3FF) << 10
            | (((ppn >> 10) & 0x1FF) << 20)
            | (((ppn >> 19) & 0x1FFFFFFF) << 29)
        )

    def _write_pte(self, hart: HartWithRegs, pa: int, value: int) -> None:
        assert hart.mem_write_phy is not None
        hart.mem_write_phy(pa, value.to_bytes(8, "little"))

    def _pointer(self, hart: HartWithRegs, pa: int, ppn: int) -> None:
        self._write_pte(hart, pa, PTE_V | self._encode_ppn(ppn))

    def _leaf(
        self,
        hart: HartWithRegs,
        pa: int,
        ppn: int,
        flags: int,
    ) -> None:
        self._write_pte(
            hart,
            pa,
            PTE_V | PTE_A | PTE_D | flags | self._encode_ppn(ppn),
        )

    def _build_tables(self, hart: HartWithRegs) -> None:
        self._pointer(hart, 0x8000_1000, 0x80002)
        self._pointer(hart, 0x8000_2000, 0x80003)
        self._leaf(
            hart,
            0x8000_3000 + 1 * 8,
            0x80000,
            PTE_R | PTE_W | PTE_X | PTE_U,
        )
        self._pointer(hart, 0x8000_4000 + 2 * 8, 0x80005)
        self._pointer(hart, 0x8000_5000, 0x80006)
        # G-stage 把 VS 页表页 GPA 0x80001000/2000/3000 恒等映射.
        for idx, ppn in ((1, 0x80001), (2, 0x80002), (3, 0x80003)):
            self._leaf(
                hart,
                0x8000_6000 + idx * 8,
                ppn,
                PTE_R | PTE_W | PTE_X,
            )
        self._leaf(
            hart,
            0x8000_6000,
            0x80020,
            PTE_R | PTE_W | PTE_X,
        )

    def _enable(self, hart: HartWithRegs) -> None:
        self._build_tables(hart)
        hart.vsatp_val = (SATP_MODE_SV39 << 60) | 0x80001
        hart.hgatp_val = (SATP_MODE_SV39 << 60) | (3 << 44) | 0x80004
        hart.csrs["vsstatus"].val = 1 << 18  # vsstatus.SUM
        hart.is_virtual = True

    def test_virtual_translation_maps_and_inserts_tagged_tlb(
        self, hart: HartWithRegs
    ) -> None:
        self._enable(hart)
        ok, pa = hart.translate_addr(self.VA)
        assert ok and pa == self.PA
        assert len(hart.dtlb) == 1
        entry = hart.dtlb.entries[0]
        assert entry.is_virtual
        assert entry.vmid == 3
        ok2, pa2 = hart.translate_addr(self.VA)
        assert ok2 and pa2 == self.PA
        assert len(hart.dtlb) == 1

    def test_tlb_separates_host_and_virtual_entries(
        self, hart: HartWithRegs
    ) -> None:
        hart.dtlb.insert(
            0x1,
            0x80020,
            0x7,
            TlbAttrs(vmid=3, is_virtual=True),
        )
        hart.dtlb.insert(
            0x1,
            0x80021,
            0x7,
            TlbAttrs(vmid=0, is_virtual=False),
        )
        hit_v, ppn_v, _ = hart.dtlb.lookup(1, vmid=3, is_virtual=True)
        hit_h, ppn_h, _ = hart.dtlb.lookup(1, vmid=0, is_virtual=False)
        assert hit_v and ppn_v == 0x80020
        assert hit_h and ppn_h == 0x80021
        hart.dtlb.flush(
            1,
            vmid=3,
            is_virtual=True,
        )
        assert not hart.dtlb.lookup(1, vmid=3, is_virtual=True)[0]
        assert hart.dtlb.lookup(1, vmid=0, is_virtual=False)[0]

    def test_g_stage_fault_is_reported_as_guest_page_fault(
        self, hart: HartWithRegs
    ) -> None:
        self._enable(hart)
        # 清除 G-stage 叶子页表项.
        self._write_pte(hart, 0x8000_6000, 0)
        ok, _pa = hart.translate_addr(self.VA)
        assert not ok
        assert hart._last_translation_fault is TrapType.LdGuestPageFault
        assert hart._last_guest_fault_gpa == self.GPA

    def test_vs_stage_fault_is_reported_as_page_fault(
        self, hart: HartWithRegs
    ) -> None:
        self._enable(hart)
        self._write_pte(hart, 0x8000_3000 + 8, 0)
        ok, _pa = hart.translate_addr(self.VA)
        assert not ok
        assert hart._last_translation_fault is TrapType.LdPageFault

    def test_implicit_g_stage_fault_records_pte_gpa_and_tinst(
        self, hart: HartWithRegs
    ) -> None:
        self._enable(hart)
        # 清除 VS 根页表页 GPA 0x80001000 的 G-stage 映射.
        self._write_pte(hart, 0x8000_6000 + 1 * 8, 0)
        ok, _pa = hart.translate_addr(self.VA)
        assert not ok
        assert hart._last_translation_fault is TrapType.LdGuestPageFault
        assert hart._last_guest_fault_gpa == 0x8000_1000
        assert hart._last_guest_fault_tinst != 0
        assert hart._last_translation_is_gva

    def test_vu_mode_ignores_g_stage_u_bit(self, hart: HartWithRegs) -> None:
        self._enable(hart)
        hart.mode = RiscvMode.U
        hart.csrs["vsstatus"].val = 0
        ok, pa = hart.translate_addr(self.VA)
        assert ok and pa == self.PA

    def test_virtual_entry_retained_across_mode_switch(
        self, hart: HartWithRegs
    ) -> None:
        self._enable(hart)
        hart.translate_addr(self.VA)
        hart.is_virtual = False
        assert len(hart.dtlb) == 1
        assert hart.dtlb.entries[0].is_virtual
        # satp 改写按既有语义刷新 TLB, 随后建立的单阶段条目不再带虚拟标记.
        root_pa = 0x8000_7000
        self._pointer(hart, root_pa, 0x80008)
        self._pointer(hart, 0x8000_8000, 0x80009)
        self._leaf(hart, 0x8000_9000 + 8, 0x80021, PTE_R | PTE_W)
        hart.satp_val = (SATP_MODE_SV39 << 60) | (root_pa >> 12)
        ok, pa = hart.translate_addr(self.VA)
        assert ok and pa == 0x8002_1000
        valid = [e for e in hart.dtlb.entries if e.valid]
        assert len(valid) == 1
        assert not valid[0].is_virtual

    def test_vsatp_write_flushes_virtual_tlb_entries(
        self, hart: HartWithRegs
    ) -> None:
        self._enable(hart)
        hart.translate_addr(self.VA)
        assert len(hart.dtlb) == 1
        hart.vsatp_val = (SATP_MODE_SV39 << 60) | 0x80001
        assert len(hart.dtlb) == 0

    def test_virtual_mem_read_uses_two_stage_translation(
        self, hart: HartWithRegs
    ) -> None:
        self._enable(hart)
        assert hart.mem_write_phy is not None
        hart.mem_write_phy(self.PA, b"VMLD")
        assert hart.mem_read(self.VA, 4) == b"VMLD"
        assert len(hart.dtlb) == 1
        assert hart.dtlb.entries[0].is_virtual

    def test_virtual_instruction_fetch_uses_tagged_itlb(
        self, hart: HartWithRegs
    ) -> None:
        self._enable(hart)
        hart.mode = RiscvMode.U
        hart.csrs["vsstatus"].val = 0
        ok, pa = hart.check_instruction_fetch(self.VA)
        assert ok and pa == self.PA
        valid = [e for e in hart.itlb.entries if e.valid]
        assert len(valid) == 1
        assert valid[0].is_virtual and valid[0].vmid == 3
