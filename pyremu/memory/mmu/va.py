# SPDX-LICENSE-IDENTIFIER: MIT
"""Sv39 虚拟地址分解、规范形式校验与页表页号提取."""

from __future__ import annotations

from pyremu.basic_types import IntQuad


def sv39_vpn(va: int) -> tuple:
    """将 39 位虚拟地址分解为 (vpn2, vpn1, vpn0)."""
    return (
        (va >> 30) & 0x1FF,
        (va >> 21) & 0x1FF,
        (va >> 12) & 0x1FF,
    )


def _sv48_vpn(va: int) -> tuple:
    """将 48 位虚拟地址分解为 (vpn3, vpn2, vpn1, vpn0)."""
    vpn0 = (va >> 12) & 0x1FF
    vpn1 = (va >> 21) & 0x1FF
    vpn2 = (va >> 30) & 0x1FF
    vpn3 = (va >> 39) & 0x1FF
    return vpn3, vpn2, vpn1, vpn0


def sv39_decompose_va(va: int) -> IntQuad:
    """将 39 位虚拟地址分解为 (vpn2, vpn1, vpn0, page_offset).

    可用于调试器页表遍历展示.
    """
    vpn2 = (va >> 30) & 0x1FF
    vpn1 = (va >> 21) & 0x1FF
    vpn0 = (va >> 12) & 0x1FF
    offset = va & 0xFFF
    return vpn2, vpn1, vpn0, offset


def satp_root_ppn(satp_val: int) -> int:
    """从 satp CSR 值中提取根页表物理页号 (44-bit PPN)."""
    return satp_val & ((1 << 44) - 1)


def sv39_canonical_va(va: int) -> int | None:
    """验证 Sv39 虚拟地址的规范形式.

    RISC-V Sv39 要求 VA[63:39] 全部等于 VA[38] (符号扩展).
    若 *va* 满足此要求, 返回规范形式; 否则返回 None.
    """
    sign_bit = (va >> 38) & 1
    if sign_bit:
        canonical = va | 0xFFFFFF80_00000000  # 高 25 位补 1
    else:
        canonical = va & 0x7F_FFFFFFFF  # 高 25 位清零
    return canonical if va == canonical else None


__all__ = [
    "satp_root_ppn",
    "sv39_canonical_va",
    "sv39_decompose_va",
    "sv39_vpn",
]
