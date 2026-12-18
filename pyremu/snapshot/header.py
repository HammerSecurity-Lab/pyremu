# SPDX-LICENSE-IDENTIFIER: MIT
"""快照文件头与格式常量."""

from __future__ import annotations

from dataclasses import dataclass
import struct

from pyremu.basic_types.exceptions import SnapshotError

MAGIC = b"PYRMUSNP"
VERSION = 1
# magic、version、metadata 偏移与长度.
HEADER = struct.Struct("<8sIQI")
HEADER_SIZE = HEADER.size
MAX_METADATA_BYTES = 64 << 20


@dataclass(frozen=True, slots=True)
class SnapshotHeader:
    """快照文件头."""

    version: int
    metadata_offset: int
    metadata_length: int

    def encode(self) -> bytes:
        """把文件头编码为固定长度的字节串."""
        return HEADER.pack(
            MAGIC,
            self.version,
            self.metadata_offset,
            self.metadata_length,
        )

    @classmethod
    def decode(cls, raw: bytes) -> SnapshotHeader:
        """校验并解码快照文件头."""
        if len(raw) != HEADER_SIZE:
            raise SnapshotError("快照文件头不完整")
        magic, version, meta_offset, meta_length = HEADER.unpack(raw)
        if magic != MAGIC:
            raise SnapshotError("快照文件标识不匹配")
        if version != VERSION:
            raise SnapshotError(f"不支持的快照版本: {version}")
        if meta_length == 0 or meta_length > MAX_METADATA_BYTES:
            raise SnapshotError("快照元数据长度非法")
        if meta_offset < HEADER_SIZE:
            raise SnapshotError("快照元数据偏移非法")
        return cls(version, meta_offset, meta_length)


__all__ = [
    "HEADER",
    "HEADER_SIZE",
    "MAGIC",
    "MAX_METADATA_BYTES",
    "SnapshotHeader",
    "VERSION",
]
