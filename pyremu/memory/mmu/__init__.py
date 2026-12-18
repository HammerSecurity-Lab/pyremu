# SPDX-LICENSE-IDENTIFIER: MIT
"""RISC-V 内存管理单元 (MMU): 页表项、Sv39 遍历与地址翻译."""

from pyremu.memory.mmu.pte import MemAccessMode, PTE, pte_flags_str
from pyremu.memory.mmu.two_stage import (
    IMPLICIT_LOAD_PSEUDOINSTR_RV64,
    IMPLICIT_STORE_PSEUDOINSTR_RV64,
    sv39_two_stage_translate,
    TwoStageRoots,
    TwoStageTranslation,
    TwoStageTranslator,
)
from pyremu.memory.mmu.va import (
    satp_root_ppn,
    sv39_canonical_va,
    sv39_decompose_va,
    sv39_vpn,
)
from pyremu.memory.mmu.walk import (
    AdUpdate,
    PageWalkAccess,
    reject_ad_update,
    sv39_walk,
    Sv39Walker,
    translate_va,
)

__all__ = [
    "AdUpdate",
    "IMPLICIT_LOAD_PSEUDOINSTR_RV64",
    "IMPLICIT_STORE_PSEUDOINSTR_RV64",
    "MemAccessMode",
    "PTE",
    "PageWalkAccess",
    "Sv39TableHooks",
    "Sv39Walker",
    "TwoStageRoots",
    "TwoStageTranslation",
    "TwoStageTranslator",
    "pte_flags_str",
    "reject_ad_update",
    "satp_root_ppn",
    "sv39_canonical_va",
    "sv39_decompose_va",
    "sv39_two_stage_translate",
    "sv39_vpn",
    "sv39_walk",
    "translate_va",
]
