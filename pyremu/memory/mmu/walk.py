# SPDX-LICENSE-IDENTIFIER: MIT
"""Sv39 页表遍历、A/D 位处理与单阶段地址翻译."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from pyremu.basic_types import IntPair, IntTriple
from pyremu.memory.consts import (
    PAGE_SHIFT,
    PAGE_SIZE,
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
from pyremu.memory.mmu.pte import PTE
from pyremu.memory.mmu.va import sv39_vpn
from pyremu.utils.mask import mask64

# 缺 A/D 时的处置: 入参为页表项地址、页表项原值与是否写访问, 返回生效的页表项
# 原值; 返回 None 表示本次访问按缺页处理, 页表项保持不变.
AdUpdate = Callable[[int, int, bool], int | None]
LeafEntry = IntPair
LeafTranslation = tuple[bool, int, int, int]
WalkResult = tuple[bool, int, int, int]
TranslationResult = tuple[bool, int, int]
PteRead = IntTriple


@dataclass(frozen=True)
class PageWalkAccess:
    """一次页表访问的属性.

    is_write 为写访问. ad_update 在叶子页表项缺少本次访问要求的 A/D 位时调用,
    由平台的策略决定置位或按缺页处理; 取 None 时按硬件更新处理: 提供写回调时
    置位缺失的位, 未提供时只读取不写入.
    """

    is_write: bool = False
    ad_update: AdUpdate | None = None


def reject_ad_update(
    pte_addr: int,
    raw: int,
    is_write: bool,
) -> None:
    """缺 A/D 时按缺页处理, 供未声明 Svadu 的平台使用."""
    return None


@dataclass(frozen=True, slots=True)
class Sv39TableHooks:
    """Sv39 遍历的页表项地址换算与根索引位宽配置."""

    translate: Callable[[int], int] | None = None
    write_translate: Callable[[int], int] | None = None
    root_index_bits: int = 9


class Sv39Walker:
    """按一次访问的访存回调与访问属性执行 Sv39 页表遍历.

    table_translate 给出时, 每级页表项地址先经该回调换算为物理地址;
    两阶段翻译借此把 VS-stage 页表访问经 G-stage 翻译. root_index_bits
    为根页表索引位宽, Sv39 为 9, Sv39x4 G-stage 为 11.
    """

    def __init__(
        self,
        mem_read_phy: Callable[[int, int], bytes],
        mem_write_phy: Callable[[int, bytes], None] | None = None,
        access: PageWalkAccess = PageWalkAccess(),
        hooks: Sv39TableHooks = Sv39TableHooks(),
    ) -> None:
        self.mem_read_phy = mem_read_phy
        self.mem_write_phy = mem_write_phy
        self.access = access
        self.table_translate = hooks.translate
        self.root_index_bits = hooks.root_index_bits
        self.table_write_translate = hooks.write_translate

    def _read_pte(self, pa: int) -> int:
        """从物理内存读取一个 64 位页表项."""
        return int.from_bytes(
            self.mem_read_phy(pa, 8),
            "little",
            signed=False,
        )

    def _apply_ad(
        self,
        gpa_pte: int,
        pte_addr: int,
        raw: int,
    ) -> int | None:
        """校验本次访问的 A/D 要求, 返回本次生效的页表项原值.

        要求不满足且 access.ad_update 给出 None 时返回 None, 由调用方按缺页
        处理. 未给出 ad_update 时按硬件更新处理; 此时 mem_write_phy 为 None
        表示只读取不写入, 供调试器的只读查询使用.
        """
        if not (raw & PTE_V):
            return raw
        need_a = (raw & PTE_A) == 0
        need_d = self.access.is_write and (raw & PTE_D) == 0
        if not need_a and not need_d:
            return raw
        if self.access.ad_update is not None:
            return self.access.ad_update(
                pte_addr,
                raw,
                self.access.is_write,
            )
        if self.mem_write_phy is None:
            return raw
        new_raw = raw | PTE_A
        if need_d:
            new_raw |= PTE_D
        write_pa = pte_addr
        if self.table_write_translate is not None:
            write_pa = self.table_write_translate(gpa_pte)
        self.mem_write_phy(write_pa, new_raw.to_bytes(8, "little"))
        return new_raw

    def _leaf_translation(
        self,
        gpa_pte: int,
        pte_addr: int,
        raw: int,
        leaf: LeafEntry,
        page_size: int,
    ) -> LeafTranslation:
        """叶子页表项的 A/D 处置与翻译结果; A/D 要求不满足时给出失败."""
        effective = self._apply_ad(gpa_pte, pte_addr, raw)
        if effective is None:
            return False, 0, 0, 0
        perm = leaf[1] | (effective & (PTE_A | PTE_D))
        return True, leaf[0], perm, page_size

    @staticmethod
    def _pte_reserved_violated(raw: int) -> bool:
        """页表项是否违反 Sv39 的保留位约束.

        未实现 Svnapot、Svpbmt 与 Svade, 页表项的位 [63:54] 为保留位, 必须
        为 0; 非叶页表项的 D、A 与 U 位同为保留位, 必须为 0. 任一约束被违反
        时该页表项无效, 按缺页处理.
        """
        if raw >> 54:
            return True
        if raw & (PTE_R | PTE_W | PTE_X):
            return False
        return raw & (PTE_D | PTE_A | PTE_U) != 0

    @staticmethod
    def _is_leaf_pte(pte) -> bool:
        """页表项是否为叶子项: V 置位且 R、W、X 中至少一位置位.

        W 置位而 R 清零属保留编码, 仍按叶子项处理, 由权限检查投递缺页;
        按指针处理会深入该页继续遍历.
        """
        return bool(pte.v) and bool(pte.r or pte.w or pte.x)

    @staticmethod
    def _pte_perm_flags(pte: PTE) -> int:
        """提取 PTE 的权限标志位 (R|W|X|U)."""
        return pte.raw & (PTE_R | PTE_W | PTE_X | PTE_U)

    def _leaf_fields(self, raw: int) -> LeafEntry | None:
        """取叶子页表项的 (PPN, 权限位); 不是合法叶子项时返回 None."""
        if self._pte_reserved_violated(raw):
            return None
        pte = PTE.from_int(raw)
        if not self._is_leaf_pte(pte):
            return None
        return pte.ppn, self._pte_perm_flags(pte)

    def _next_ppn(self, raw: int) -> int | None:
        """取指向下一级页表的指针项的 PPN; 不是指针项时返回 None."""
        if self._pte_reserved_violated(raw):
            return None
        pte = PTE.from_int(raw)
        return pte.ppn if pte.v and not (pte.r or pte.w or pte.x) else None

    def _level1_leaf(self, raw: int, va: int) -> LeafEntry | None:
        """返回根页表中 1 GiB 叶子项的 (PPN, 权限位); 非叶子项时返回 None.

        1 GiB 超级页要求 PPN[1:0] 为 0, 否则该页表项无效.
        """
        got = self._leaf_fields(raw)
        if got is None or got[0] & 0x3FFFF:
            return None
        ppn = (got[0] & 0xFFFF_FFFF_FFFC_0000) | ((va >> 12) & 0x3FFFF)
        return ppn, got[1]

    def _level2_leaf(self, raw: int, va: int) -> LeafEntry | None:
        """返回二级页表中 2 MiB 叶子项的 (PPN, 权限位); 非叶子项时返回 None.

        2 MiB 超级页要求 PPN[0] 为 0, 否则该页表项无效.
        """
        got = self._leaf_fields(raw)
        if got is None or got[0] & 0x1FF:
            return None
        return (got[0] & 0xFFFF_FFFF_FFFF_FE00) | ((va >> 12) & 0x1FF), got[1]

    def _translate_pte_addr(self, gpa_pte: int) -> int:
        """把页表项地址换算为物理地址; 未提供 table_translate 时保持不变."""
        if self.table_translate is None:
            return gpa_pte
        return self.table_translate(gpa_pte)

    def _read_pte_at_level(
        self,
        table_addr: int,
        index: int,
    ) -> PteRead:
        """读取一级页表中的页表项, 返回 (页表项地址, 物理地址, 原始值)."""
        gpa_pte = table_addr + index * 8
        pte_addr = self._translate_pte_addr(gpa_pte)
        return gpa_pte, pte_addr, self._read_pte(pte_addr)

    def walk(self, root_ppn: int, va: int) -> WalkResult:
        """Sv39 三级页表遍历.

        Args:
            root_ppn: satp.PPN 字段 (根页表物理页号).
            va: 39 位虚拟地址.

        Returns:
            (success: bool, ppn: int, perm_flags: int, page_size: int)
        """
        vpn = sv39_vpn(va)  # (vpn2, vpn1, vpn0)

        # 一级页表: 基址 = root_ppn << PAGE_SHIFT, 索引 vpn[2]
        table_addr = mask64(root_ppn << PAGE_SHIFT)
        root_index = (va >> 30) & ((1 << self.root_index_bits) - 1)
        gpa_pte, pte_addr, raw = self._read_pte_at_level(table_addr, root_index)
        leaf = self._level1_leaf(raw, va)
        if leaf is not None:
            return self._leaf_translation(gpa_pte, pte_addr, raw, leaf, 1 << 30)
        l1_ppn = self._next_ppn(raw)
        if l1_ppn is None:
            return False, 0, 0, 0

        # 二级页表
        table_addr = mask64(l1_ppn << PAGE_SHIFT)
        gpa_pte, pte_addr, raw = self._read_pte_at_level(table_addr, vpn[1])
        leaf = self._level2_leaf(raw, va)
        if leaf is not None:
            return self._leaf_translation(
                gpa_pte,
                pte_addr,
                raw,
                leaf,
                2 * 1024 * 1024,
            )
        l2_ppn = self._next_ppn(raw)
        if l2_ppn is None:
            return False, 0, 0, 0

        # 三级页表 (4 KiB 普通页)
        table_addr = mask64(l2_ppn << PAGE_SHIFT)
        gpa_pte, pte_addr, raw = self._read_pte_at_level(table_addr, vpn[2])
        leaf = self._leaf_fields(raw)
        if leaf is None:
            return False, 0, 0, 0
        return self._leaf_translation(gpa_pte, pte_addr, raw, leaf, PAGE_SIZE)

    def translate(self, va: int, satp_val: int) -> TranslationResult:
        """根据 satp 配置把虚拟地址翻译为物理地址.

        当前仅支持 Bare (直接等同物理地址) 和 Sv39.

        Returns:
            (success: bool, pa: int, perm: int)
            perm 为 PTE 权限位 (R|W|X|U) 与 A/D 位, Bare 模式下固定返回 0xF.
        """
        mode = satp_val >> 60

        if mode == SATP_MODE_BARE:
            # 无地址翻译: VA 即 PA; 全权限 (物理地址无页级保护)
            return True, mask64(va), 0xF

        if mode == SATP_MODE_SV39:
            root_ppn = satp_val & ((1 << 44) - 1)
            ok, ppn, perm, _ = self.walk(root_ppn, va)
            if not ok:
                return False, 0, 0
            offset = va & (PAGE_SIZE - 1)
            pa = (ppn << PAGE_SHIFT) | offset
            return True, mask64(pa), perm

        # Sv48 等其他模式暂未实现
        return False, 0, 0


def sv39_walk(
    root_ppn: int,
    va: int,
    mem_read_phy: Callable[[int, int], bytes],
    mem_write_phy: Callable[[int, bytes], None] | None = None,
    access: PageWalkAccess = PageWalkAccess(),
) -> WalkResult:
    """执行一次 Sv39 页表遍历; 参数同 Sv39Walker.walk."""
    return Sv39Walker(
        mem_read_phy,
        mem_write_phy,
        access,
    ).walk(root_ppn, va)


def translate_va(
    va: int,
    satp_val: int,
    mem_read_phy: Callable[[int, int], bytes],
    mem_write_phy: Callable[[int, bytes], None] | None = None,
    access: PageWalkAccess = PageWalkAccess(),
) -> TranslationResult:
    """按 satp 配置翻译虚拟地址; 参数同 Sv39Walker.translate."""
    return Sv39Walker(
        mem_read_phy,
        mem_write_phy,
        access,
    ).translate(va, satp_val)


__all__ = [
    "AdUpdate",
    "PageWalkAccess",
    "Sv39TableHooks",
    "Sv39Walker",
    "reject_ad_update",
    "sv39_walk",
    "translate_va",
]
