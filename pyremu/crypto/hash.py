# SPDX-LICENSE-IDENTIFIER: MIT
"""通用散列哈希接口: SHA-256 与 BLAKE2s."""

from __future__ import annotations

import hashlib

BytesLike = bytes | bytearray | memoryview | str


def _as_bytes(data: BytesLike) -> bytes:
    if isinstance(data, str):
        return data.encode("utf-8")
    return bytes(data)


def hash_bytes(
    data: BytesLike,
    algorithm: str = "sha256",
    digest_size: int = 0,
) -> bytes:
    """计算数据的摘要字节; blake2s 的 digest_size 取 1 到 32."""
    raw = _as_bytes(data)
    if algorithm == "blake2s":
        size = digest_size or 32
        return hashlib.blake2s(raw, digest_size=size).digest()
    digest = hashlib.new(algorithm, raw).digest()
    return digest[:digest_size] if digest_size else digest


def hash_hex(
    data: BytesLike,
    algorithm: str = "sha256",
    digest_size: int = 0,
) -> str:
    """计算数据的十六进制摘要文本."""
    return hash_bytes(data, algorithm, digest_size).hex()


def sha256_hex(data: BytesLike) -> str:
    """计算 SHA-256 十六进制摘要文本."""
    return hash_hex(data, "sha256")


def blake2s_hex(data: BytesLike, digest_size: int = 32) -> str:
    """计算 BLAKE2s 十六进制摘要文本."""
    return hash_hex(data, "blake2s", digest_size)


__all__ = [
    "blake2s_hex",
    "hash_bytes",
    "hash_hex",
    "sha256_hex",
]
