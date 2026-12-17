# SPDX-LICENSE-IDENTIFIER: MIT
"""套接字层的错误码与异常基类.

错误码是稳定标识, 供协议层映射为对端可见的错误. 异常消息只用于本地日志.
"""

from __future__ import annotations

# 帧编码与解码.
FRAME_TOO_LARGE = "frame_too_large"
FRAME_BAD_MAGIC = "frame_bad_magic"
FRAME_BAD_VERSION = "frame_bad_version"
FRAME_BAD_CHECKSUM = "frame_bad_checksum"

# 绑定、令牌与 TLS 配置.
BIND_NOT_EXPLICIT = "bind_not_explicit"
TOKEN_MISSING = "token_missing"
TOKEN_INVALID = "token_invalid"
TLS_CONFIG_INVALID = "tls_config_invalid"


class SockError(ValueError):
    """带稳定错误码的套接字层异常."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class NetLinkError(RuntimeError):
    """链路传输失败."""


__all__ = [
    "BIND_NOT_EXPLICIT",
    "FRAME_BAD_CHECKSUM",
    "FRAME_BAD_MAGIC",
    "FRAME_BAD_VERSION",
    "FRAME_TOO_LARGE",
    "TLS_CONFIG_INVALID",
    "TOKEN_INVALID",
    "TOKEN_MISSING",
    "SockError",
    "NetLinkError",
]
