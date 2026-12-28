# SPDX-LICENSE-IDENTIFIER: MIT
"""Sv39 两阶段地址翻译: VS-stage 与 G-stage.

VS-stage 页表访问本身以 guest physical address 寻址, 每一级页表项必须先经
G-stage 翻译为物理地址再读取. G-stage 翻译失败时该次访问按 guest-page fault
处理, 故障地址记录在 htval/mtval2, 隐式页表项读取本身失败时 htinst/mtinst
记录一条 RV64 隐式 load 伪指令 0x3000.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from pyremu.memory.consts import (
    PAGE_SHIFT,
    PAGE_SIZE,
    PTE_A,
    PTE_D,
    PTE_R,
    PTE_U,
    PTE_W,
    PTE_X,
    SATP_MODE_BARE,
    SATP_MODE_SV39,
)
from pyremu.memory.mmu.walk import (
    PageWalkAccess,
    Sv39TableHooks,
    Sv39Walker,
)
from pyremu.utils.mask import mask64

_BARE_PERM = PTE_R | PTE_W | PTE_X | PTE_U | PTE_A | PTE_D
_BARE_PAGE_SIZE = 1 << 30
IMPLICIT_LOAD_PSEUDOINSTR_RV64 = 0x3000
IMPLICIT_STORE_PSEUDOINSTR_RV64 = 0x3020


class _ImplicitGuestFaultError(Exception):
    """G-stage 翻译失败发生在 VS-stage 页表访问期间."""

    def __init__(self, gpa: int, is_store: bool = False) -> None:
        super().__init__(gpa)
        self.gpa = gpa
        self.is_store = is_store


@dataclass(frozen=True, slots=True)
class TwoStageRoots:
    """两阶段翻译使用的 VS-stage 与 G-stage 根页表页号与模式."""

    vs_root_ppn: int
    g_root_ppn: int
    vs_mode: int = SATP_MODE_SV39
    g_mode: int = SATP_MODE_SV39


@dataclass(frozen=True, slots=True)
class TwoStageTranslation:
    """一次两阶段翻译的结果."""

    is_success: bool
    pa: int
    perm: int
    page_size: int
    vs_perm: int
    g_perm: int
    gpa: int = 0
    is_g_stage_fault: bool = False
    is_implicit_fault: bool = False
    is_implicit_store_fault: bool = False


def _g_stage_read_allowed(perm: int, mxr: bool) -> bool:
    """G-stage 页表项是否允许作为隐式读取访问: 要求 R 或 MXR 下允许 X."""
    if perm & PTE_R:
        return True
    return bool(mxr and (perm & PTE_X))


VsWalkResult = tuple[bool, int, int, int]


class TwoStageTranslator:
    """按给定根页表与访存回调执行一次两阶段翻译."""

    def __init__(
        self,
        roots: TwoStageRoots,
        mem_read_phy: Callable[[int, int], bytes],
        mem_write_phy: Callable[[int, bytes], None] | None = None,
        access: PageWalkAccess = PageWalkAccess(),
        is_g_mxr: bool = False,
    ) -> None:
        self.roots = roots
        self.mem_read_phy = mem_read_phy
        self.mem_write_phy = mem_write_phy
        self.access = access
        self.is_g_mxr = is_g_mxr
        self.table_access = PageWalkAccess(
            is_write=False,
            ad_update=access.ad_update,
        )

    def _translate_g_stage(
        self,
        gpa: int,
        access: PageWalkAccess,
    ) -> VsWalkResult:
        """把 guest physical address 经 G-stage 翻译为物理地址.

        Returns:
            (success, pa, g_perm, g_page_size)
        """
        if self.roots.g_mode == SATP_MODE_BARE:
            return True, mask64(gpa), _BARE_PERM, _BARE_PAGE_SIZE
        if self.roots.g_mode != SATP_MODE_SV39:
            return False, 0, 0, 0
        walker = Sv39Walker(
            self.mem_read_phy,
            self.mem_write_phy,
            access,
            hooks=Sv39TableHooks(root_index_bits=11),
        )
        ok, ppn, g_perm, page_size = walker.walk(
            self.roots.g_root_ppn,
            gpa,
        )
        if not ok:
            return False, 0, 0, 0
        pa = mask64((ppn << PAGE_SHIFT) | (gpa & (PAGE_SIZE - 1)))
        return True, pa, g_perm, page_size

    def _translate_vs_pte(self, gpa_pte: int) -> int:
        """把 VS-stage 页表项的 guest physical 地址翻译为物理地址.

        隐式页表项读取失败时抛出 _ImplicitGuestFaultError, 携带故障页表项的
        guest physical address.
        """
        if self.roots.g_mode == SATP_MODE_BARE:
            return mask64(gpa_pte)
        if self.roots.g_mode != SATP_MODE_SV39:
            raise _ImplicitGuestFaultError(mask64(gpa_pte))
        ok, pa, g_perm, _page_size = self._translate_g_stage(
            gpa_pte,
            self.table_access,
        )
        if not ok or not _g_stage_read_allowed(g_perm, self.is_g_mxr):
            raise _ImplicitGuestFaultError(mask64(gpa_pte))
        return pa

    def _translate_vs_pte_write(self, gpa_pte: int) -> int:
        """把 VS-stage 页表项 A/D 写回经 G-stage 翻译并检查写权限."""
        if self.roots.g_mode == SATP_MODE_BARE:
            return mask64(gpa_pte)
        if self.roots.g_mode != SATP_MODE_SV39:
            raise _ImplicitGuestFaultError(mask64(gpa_pte), True)
        ok, pa, g_perm, _page_size = self._translate_g_stage(
            gpa_pte,
            self.table_access,
        )
        if not ok or not (g_perm & PTE_R) or not (g_perm & PTE_W):
            raise _ImplicitGuestFaultError(mask64(gpa_pte), True)
        return pa

    def _walk_vs_stage(self, va: int) -> VsWalkResult:
        """执行 VS-stage 遍历, 给出 GPA、VS 权限与页大小."""
        if self.roots.vs_mode == SATP_MODE_BARE:
            return True, mask64(va), _BARE_PERM, _BARE_PAGE_SIZE
        if self.roots.vs_mode != SATP_MODE_SV39:
            return False, 0, 0, 0
        walker = Sv39Walker(
            self.mem_read_phy,
            self.mem_write_phy,
            self.access,
            hooks=Sv39TableHooks(
                translate=(
                    None
                    if self.roots.g_mode == SATP_MODE_BARE
                    else self._translate_vs_pte
                ),
                write_translate=(
                    None
                    if self.roots.g_mode == SATP_MODE_BARE
                    else self._translate_vs_pte_write
                ),
            ),
        )
        ok, ppn, vs_perm, page_size = walker.walk(
            self.roots.vs_root_ppn,
            va,
        )
        if not ok:
            return False, 0, 0, 0
        gpa = mask64((ppn << PAGE_SHIFT) | (va & (PAGE_SIZE - 1)))
        return True, gpa, vs_perm, page_size

    def translate(self, va: int) -> TwoStageTranslation:
        """执行一次两阶段翻译并给出结果与故障归属."""
        try:
            ok1, gpa, vs_perm, page1 = self._walk_vs_stage(va)
        except _ImplicitGuestFaultError as exc:
            return TwoStageTranslation(
                False,
                0,
                0,
                0,
                0,
                0,
                exc.gpa,
                True,
                True,
                exc.is_store,
            )
        if not ok1:
            return TwoStageTranslation(False, 0, 0, 0, 0, 0)

        ok2, pa, g_perm, page2 = self._translate_g_stage(gpa, self.access)
        if not ok2:
            return TwoStageTranslation(
                False,
                0,
                0,
                0,
                vs_perm,
                0,
                gpa,
                True,
            )
        return TwoStageTranslation(
            True,
            pa,
            vs_perm & g_perm,
            min(page1, page2),
            vs_perm,
            g_perm,
            gpa,
        )


def sv39_two_stage_translate(
    roots: TwoStageRoots,
    va: int,
    mem_read_phy: Callable[[int, int], bytes],
    mem_write_phy: Callable[[int, bytes], None] | None = None,
    access: PageWalkAccess = PageWalkAccess(),
) -> TwoStageTranslation:
    """执行 Sv39 两阶段翻译: VS-stage 先给出 GPA, 再经 G-stage 给出 PA."""
    return TwoStageTranslator(
        roots,
        mem_read_phy,
        mem_write_phy,
        access,
    ).translate(va)


__all__ = [
    "IMPLICIT_LOAD_PSEUDOINSTR_RV64",
    "IMPLICIT_STORE_PSEUDOINSTR_RV64",
    "TwoStageRoots",
    "TwoStageTranslation",
    "TwoStageTranslator",
    "sv39_two_stage_translate",
]
