# SPDX-LICENSE-IDENTIFIER: MIT
"""Sv39 页表项与地址翻译模式."""

from __future__ import annotations

from enum import Enum

from pyremu.memory.consts import (
    PTE_A,
    PTE_D,
    PTE_G,
    PTE_PPN0,
    PTE_PPN1,
    PTE_PPN2,
    PTE_PPN_MASK,
    PTE_R,
    PTE_U,
    PTE_V,
    PTE_W,
    PTE_X,
)
from pyremu.utils.mask import mask64

MemAccessMode = Enum(
    "MemAccessMode",
    (
        "None",  # 未启用地址翻译
        "SV32",  # 32 位 Sv32
        "SV39",  # 39 位 Sv39
        "SV48",  # 48 位 Sv48
    ),
)


class PTE:
    """RISC-V 64 位页表项。

    封装原始整数值并提供按字段的读写以及常见判断 (是否叶节点、权限检查等).
    """

    __slots__ = ("raw",)

    def __init__(self, raw: int = 0) -> None:
        self.raw = mask64(raw)

    @classmethod
    def from_int(cls, val: int) -> "PTE":
        return cls(val)

    def to_int(self) -> int:
        return self.raw

    @property
    def v(self) -> bool:
        return bool(self.raw & PTE_V)

    @v.setter
    def v(self, x: bool):
        self.raw = (self.raw & ~PTE_V) | (PTE_V if x else 0)

    def _set_flag(self, mask: int, x: bool):
        """通用标志位写入."""
        self.raw = (self.raw & ~mask) | (mask if x else 0)

    @property
    def r(self) -> bool:
        return bool(self.raw & PTE_R)

    @r.setter
    def r(self, x: bool):
        self._set_flag(PTE_R, x)

    @property
    def w(self) -> bool:
        return bool(self.raw & PTE_W)

    @w.setter
    def w(self, x: bool):
        self._set_flag(PTE_W, x)

    @property
    def x(self) -> bool:
        return bool(self.raw & PTE_X)

    @x.setter
    def x(self, x_val: bool):
        self._set_flag(PTE_X, x_val)

    @property
    def u(self) -> bool:
        return bool(self.raw & PTE_U)

    @u.setter
    def u(self, x: bool):
        self._set_flag(PTE_U, x)

    @property
    def g(self) -> bool:
        return bool(self.raw & PTE_G)

    @g.setter
    def g(self, x: bool):
        self._set_flag(PTE_G, x)

    @property
    def a(self) -> bool:
        return bool(self.raw & PTE_A)

    @a.setter
    def a(self, x: bool):
        self._set_flag(PTE_A, x)

    @property
    def d(self) -> bool:
        return bool(self.raw & PTE_D)

    @d.setter
    def d(self, x: bool):
        self._set_flag(PTE_D, x)

    @property
    def ppn0(self) -> int:
        return (self.raw & PTE_PPN0) >> 10  # 10 bits

    @property
    def ppn1(self) -> int:
        return (self.raw & PTE_PPN1) >> 20  # 9 bits

    @property
    def ppn2(self) -> int:
        return (self.raw & PTE_PPN2) >> 29  # 25 bits (Sv39 仅低 9 位有效)

    @property
    def ppn(self) -> int:
        """组合 PPN[2:0] 为完整的 44 位物理页号.

        RISC-V Sv39 编码: PTE[53:10] = PPN[43:0] (44-bit contiguous).
        PPN[2]=PTE[53:29], PPN[1]=PTE[28:20], PPN[0]=PTE[19:10].
        复原: (PPN[2] << 19) | (PPN[1] << 10) | PPN[0].
        """
        return (self.ppn2 << 19) | (self.ppn1 << 10) | self.ppn0

    @ppn.setter
    def ppn(self, val: int):
        """将 44 位物理页号拆分写入 PPN 字段 (RISC-V 标准连续编码)."""
        val &= PTE_PPN_MASK
        self.raw = (
            (self.raw & ~(PTE_PPN0 | PTE_PPN1 | PTE_PPN2))
            | ((val & 0x3FF) << 10)
            | (((val >> 10) & 0x1FF) << 20)
            | (((val >> 19) & 0x1FFFFFFF) << 29)
        )

    def is_leaf(self) -> bool:
        """叶 PTE: V 置位且 R、W、X 中至少一位置位.

        R、W、X 全为 0 且 V 置位的页表项指向下一级页表. W 置位而 R 清零属
        保留编码, 仍按叶处理并由权限检查投递缺页.
        """
        if not self.v:
            return False
        return self.r or self.w or self.x

    def is_ptr(self) -> bool:
        """是否为指向下一级页表的指针 (非叶, 非无效)."""
        return self.v and not self.r and not self.w and not self.x

    def is_valid(self) -> bool:
        return self.v

    def check_perm(
        self, want_r: bool, want_w: bool, want_x: bool, is_user: bool
    ) -> bool:
        """检查 PTE 是否满足所需的访问权限.

        规则:
        - 请求 R 或 W 时, PTE.R 必须置位
        - 请求 X 时, PTE.X 必须置位
        - 用户模式访问时 PTE.U 必须置位
        - 若未置 A (已访问), 触发 page fault 时应由软件设置
        """
        if not self.v:
            return False
        # 规范要求写访问同时具备 R 与 W: W 置位而 R 清零属保留编码.
        if (want_r or want_w) and not self.r:
            return False
        if want_w and not self.w:
            return False
        if want_x and not self.x:
            return False
        if is_user and not self.u:
            return False
        # 注: A/D 的检查通常由硬件自动完成并置位;
        # 简单实现中跳过 A/D 检查, 允许软件处理
        return True


#  PTE 标志位转换为可读字符串


FlagNameRow = tuple[int, str, bool]
_FLAG_NAMES: list[FlagNameRow] = [
    # (mask, name, leaf_only): leaf_only=True 仅对叶子 PTE 显示
    (PTE_V, "V", False),
    (PTE_R, "R", True),
    (PTE_W, "W", True),
    (PTE_X, "X", True),
    (PTE_U, "U", True),
    (PTE_G, "G", True),
    (PTE_A, "A", True),
    (PTE_D, "D", True),
]


def pte_flags_str(pte_val: int, is_leaf: bool = False) -> str:
    """将 Sv39 PTE 值渲染为权限标志字符串 (纯文本, 无 Rich 标记).

    Args:
        pte_val: 8 字节 PTE 的整数值.
        is_leaf: True 时额外标出叶子页特有标志位 (R/W/X/U/G/A/D).

    Returns:
        以空格分隔的标志名, 如 ``"V R W X A D"``. 无效时返回 ``"-"``.
    """
    parts: list[str] = []
    for mask, name, leaf_only in _FLAG_NAMES:
        if leaf_only and not is_leaf:
            continue
        if pte_val & mask:
            parts.append(name)
    return " ".join(parts) if parts else "-"


__all__ = [
    "MemAccessMode",
    "PTE",
    "pte_flags_str",
]
