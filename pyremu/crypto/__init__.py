# SPDX-LICENSE-IDENTIFIER: MIT
"""跨子系统的密码学原语.

本包不导入项目内其它子系统; 令牌供远程调试、TEE 证明与模块签名复用.
常数时间比较直接使用 cryptography 库的实现, 本包不另作封装.
"""

from __future__ import annotations

from pyremu.crypto.token import generate_token, parse_token, verify_token

__all__ = ["generate_token", "parse_token", "verify_token"]
