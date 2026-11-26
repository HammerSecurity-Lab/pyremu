# SPDX-LICENSE-IDENTIFIER: MIT
"""帧的字节布局.

帧由头部、载荷与校验码构成:

    头部   5 字节魔数, 1 字节版本, 4 字节大端载荷长度
    载荷   长度字段给出的字节数
    校验码 4 字节大端 CRC32, 覆盖头部与载荷

长度字段只计载荷, 不含头部与校验码.
"""

from __future__ import annotations

from dataclasses import dataclass
import struct
import zlib

MAGIC = b"RVDBG"
VERSION = 1

MAGIC_BYTES = len(MAGIC)
VERSION_BYTES = 1
LENGTH_BYTES = 4
CHECKSUM_BYTES = 4
HEADER_BYTES = MAGIC_BYTES + VERSION_BYTES + LENGTH_BYTES
FRAME_OVERHEAD = HEADER_BYTES + CHECKSUM_BYTES

# 单帧载荷的默认上限, 取 1 MiB. 大块内存读取由调用方分块传输.
DEFAULT_MAX_PAYLOAD_BYTES = 1 << 20

HEADER_STRUCT = struct.Struct(f">{MAGIC_BYTES}sBI")
CHECKSUM_STRUCT = struct.Struct(">I")


@dataclass(frozen=True)
class Frame:
    """一个完整帧的版本与载荷; 长度与校验码在编码时计算."""

    payload: bytes
    version: int = VERSION


def checksum(header: bytes, payload: bytes) -> int:
    """计算覆盖头部与载荷的 CRC32."""
    return zlib.crc32(payload, zlib.crc32(header))


__all__ = [
    "CHECKSUM_BYTES",
    "CHECKSUM_STRUCT",
    "DEFAULT_MAX_PAYLOAD_BYTES",
    "FRAME_OVERHEAD",
    "HEADER_BYTES",
    "HEADER_STRUCT",
    "LENGTH_BYTES",
    "MAGIC",
    "MAGIC_BYTES",
    "VERSION",
    "VERSION_BYTES",
    "Frame",
    "checksum",
]
