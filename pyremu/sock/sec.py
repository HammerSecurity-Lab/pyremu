# SPDX-LICENSE-IDENTIFIER: MIT
"""远程调试的绑定策略、令牌校验与 TLS 配置.

本模块只组合 pyremu.crypto 的原语与标准库 ssl, 不导入协议、调试服务与
Emulator.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import os
from pathlib import Path
import ssl

from pyremu.crypto import parse_token, verify_token
from pyremu.sock.errors import (
    BIND_NOT_EXPLICIT,
    SockError,
    TLS_CONFIG_INVALID,
    TOKEN_INVALID,
    TOKEN_MISSING,
)
from pyremu.utils.wrapper import raise_as

DEFAULT_BIND_HOST = "127.0.0.1"
DEFAULT_TOKEN_ENV = "PYREMU_REMOTE_TOKEN"
DEFAULT_MAX_TOKEN_FAILURES = 3


class SecurityError(SockError):
    """绑定、令牌或 TLS 配置不满足要求."""


def _strip_ipv6_brackets(host: str) -> str:
    """去掉 IPv6 地址两侧的方括号."""
    if host.startswith("[") and host.endswith("]"):
        return host[1:-1]
    return host


def is_loopback_host(host: str) -> bool:
    """判断主机名或地址是否指向回环地址, 支持 IPv4 与 IPv6."""
    name = _strip_ipv6_brackets(host)
    if name in {"localhost", "localhost."}:
        return True
    try:
        address = ipaddress.ip_address(name)
    except ValueError:
        return False
    if address.is_loopback:
        return True
    if isinstance(address, ipaddress.IPv6Address):
        mapped = address.ipv4_mapped
        return mapped is not None and mapped.is_loopback
    return False


def resolve_bind_host(
    host: str | None,
    *,
    is_explicit: bool = False,
) -> str:
    """给出监听地址; 非回环地址必须由调用方显式请求.

    IPv6 地址两侧的方括号在返回前去掉, 可直接用于 socket.bind.

    Raises:
        SecurityError: 地址不是回环地址且 is_explicit 为假.
    """
    resolved = host or DEFAULT_BIND_HOST
    if not is_loopback_host(resolved) and not is_explicit:
        raise SecurityError(
            BIND_NOT_EXPLICIT,
            "binding a non-loopback address requires an explicit request",
        )
    return _strip_ipv6_brackets(resolved)


def load_expected_token(
    env_name: str = DEFAULT_TOKEN_ENV,
    path: str | Path | None = None,
) -> bytes | None:
    """从文件或环境变量读取十六进制令牌.

    文件优先于环境变量; 两者都未给出时返回 None. 令牌为空或不是合法的
    十六进制文本时拒绝.

    Raises:
        SecurityError: 令牌文件无法读取, 或文本不是合法的令牌.
    """
    text: str | None = None
    if path is not None:
        with raise_as(
            (OSError, UnicodeError),
            SecurityError(TOKEN_MISSING, "cannot read token file"),
        ):
            text = Path(path).read_text(encoding="ascii").strip()
    else:
        configured = os.environ.get(env_name)
        if configured is not None:
            text = configured.strip()
    if not text:
        return None
    token = parse_token(text)
    if token is None or not token:
        raise SecurityError(TOKEN_INVALID, "token is not valid hex")
    return token


@dataclass
class TokenGuard:
    """按失败次数限制的令牌校验器."""

    expected: bytes
    max_failures: int = DEFAULT_MAX_TOKEN_FAILURES
    failures: int = field(default=0, init=False)

    def __post_init__(self) -> None:
        if not self.expected:
            raise SecurityError(TOKEN_INVALID, "expected token is empty")
        if self.max_failures <= 0:
            raise SecurityError(
                TOKEN_INVALID,
                "max_failures must be positive",
            )

    @property
    def is_locked(self) -> bool:
        """是否已达到失败次数上限."""
        return self.failures >= self.max_failures

    def verify(self, presented: bytes | str) -> bool:
        """校验一次令牌; 成功时清零失败计数, 失败时累加."""
        if self.is_locked:
            return False
        if verify_token(self.expected, presented):
            self.failures = 0
            return True
        self.failures += 1
        return False

    def reset(self) -> None:
        """清零失败计数."""
        self.failures = 0


def create_server_tls_context(
    certfile: str | Path,
    keyfile: str | Path,
) -> ssl.SSLContext:
    """建立服务端 TLS 上下文并加载证书与私钥.

    Raises:
        SecurityError: 证书或私钥无法加载.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with raise_as(
        OSError,
        SecurityError(TLS_CONFIG_INVALID, "cannot load certificate"),
    ):
        context.load_cert_chain(
            certfile=str(certfile),
            keyfile=str(keyfile),
        )
    return context


def create_client_tls_context(
    cafile: str | Path | None = None,
) -> ssl.SSLContext:
    """建立客户端 TLS 上下文, 校验证书与主机名.

    Raises:
        SecurityError: 指定的 CA 文件无法加载.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    if cafile is None:
        with raise_as(
            OSError,
            SecurityError(TLS_CONFIG_INVALID, "cannot load CA"),
        ):
            context.load_default_certs()
        return context
    with raise_as(
        OSError,
        SecurityError(TLS_CONFIG_INVALID, "cannot load CA"),
    ):
        context.load_verify_locations(cafile=str(cafile))
    return context


__all__ = [
    "DEFAULT_BIND_HOST",
    "DEFAULT_MAX_TOKEN_FAILURES",
    "DEFAULT_TOKEN_ENV",
    "SecurityError",
    "TokenGuard",
    "create_client_tls_context",
    "create_server_tls_context",
    "is_loopback_host",
    "load_expected_token",
    "resolve_bind_host",
]
