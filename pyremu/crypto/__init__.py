# SPDX-LICENSE-IDENTIFIER: MIT
"""跨子系统的密码学原语.

本包不导入项目内其它子系统; 令牌供远程调试、TEE 证明与模块签名复用.
常数时间比较直接使用 cryptography 库的实现, 本包不另作封装.
"""

from __future__ import annotations

from pyremu.crypto.hash import (
    blake2s_hex,
    hash_bytes,
    hash_hex,
    sha256_hex,
)
from pyremu.crypto.rand import secure_bytes, secure_hex
from pyremu.crypto.token import generate_token, parse_token, verify_token

__all__ = [
    "blake2s_hex",
    "generate_token",
    "hash_bytes",
    "hash_hex",
    "parse_token",
    "secure_bytes",
    "secure_hex",
    "sha256_hex",
    "verify_token",
]
