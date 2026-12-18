# SPDX-LICENSE-IDENTIFIER: MIT
"""访问令牌的生成、解析与校验."""

from __future__ import annotations

from cryptography.hazmat.primitives.constant_time import bytes_eq

from pyremu.crypto.rand import secure_hex
from pyremu.utils.wrapper import silent_on_err

# 默认令牌长度, 单位为字节.
TOKEN_LEN = 32


def generate_token(length: int = TOKEN_LEN) -> str:
    """生成 len 字节的随机令牌, 以十六进制文本给出.

    Raises:
        ValueError: 字节数不为正.
    """
    if length <= 0:
        raise ValueError("not positive length")
    return secure_hex(length)


@silent_on_err
def parse_token(text: str) -> bytes | None:
    """把十六进制令牌文本解析为字节; 非法文本返回 None."""
    return bytes.fromhex(text.strip())


def verify_token(expected: bytes, presented: bytes | str) -> bool:
    """
    校验令牌.
    先解析文本形式使用常数时间比较长度，不同的两个令牌直接判为不等.
    """
    if isinstance(presented, str):
        parsed = parse_token(presented)
        if parsed is None:
            return False
        presented = parsed
    return bytes_eq(expected, presented)


__all__ = ["generate_token", "parse_token", "verify_token"]
