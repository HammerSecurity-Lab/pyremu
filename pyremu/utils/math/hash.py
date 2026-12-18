# SPDX-LICENSE-IDENTIFIER: MIT
"""基于素数的非密码学散列函数."""

from __future__ import annotations

FNV_OFFSET_BASIS_32 = 0x811C9DC5
FNV_PRIME_32 = 0x01000193


def fnv1a_32(data: bytes) -> int:
    """FNV-1a 32 位散列: 以素数乘法混合每个字节."""
    value = FNV_OFFSET_BASIS_32
    for byte in data:
        value ^= byte
        value = (value * FNV_PRIME_32) & 0xFFFFFFFF
    return value


__all__ = ["FNV_OFFSET_BASIS_32", "FNV_PRIME_32", "fnv1a_32"]
