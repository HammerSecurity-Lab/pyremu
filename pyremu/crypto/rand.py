# SPDX-LICENSE-IDENTIFIER: MIT
"""密码学可用的随机源; 与 ``pyremu.utils.rand`` 的确定性伪随机流区分."""

from __future__ import annotations

import secrets


def secure_bytes(length: int) -> bytes:
    """返回 length 字节由操作系统熵源提供的随机字节."""
    if length < 0:
        raise ValueError("length must be non-negative")
    return secrets.token_bytes(length)


def secure_hex(length: int) -> str:
    """返回 length 字节随机字节的十六进制文本."""
    if length <= 0:
        raise ValueError("length must be positive")
    return secrets.token_hex(length)


__all__ = ["secure_bytes", "secure_hex"]
