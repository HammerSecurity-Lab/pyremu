# SPDX-LICENSE-IDENTIFIER: MIT
"""基本块轨迹的文件归档与统一导出接口."""

from __future__ import annotations

from dataclasses import dataclass, field
from os import PathLike
from pathlib import Path
import struct

from pyremu.basic_types import AddrRange
from pyremu.basic_types.exceptions import TraceFormatError
from pyremu.trace.record import BlockTraceRecord
from pyremu.utils.export import export_memory

BlockTraceRecords = tuple[BlockTraceRecord, ...]


@dataclass(frozen=True, slots=True)
class BlockTraceData:
    """一份完整的基本块执行轨迹."""

    records: BlockTraceRecords
    dropped: int = 0
    address_range: AddrRange = field(default_factory=AddrRange)


class BlockTraceArchive:
    """基本块轨迹文件的编码、解码与导出."""

    MAGIC = b"PYTR"
    VERSION = 1
    RECORD_SIZE = 16
    SUFFIX = ".trace"
    DEFAULT_FILENAME = "block-trace.trace"
    HEADER = struct.Struct("<4sIIQQQQ")
    RECORD = struct.Struct("<QIBBH")

    def __init__(self, target: PathLike) -> None:
        self._target = target

    def encode(self, data: BlockTraceData) -> bytes:
        """把轨迹编码为文件字节串."""
        chunks = [
            self.HEADER.pack(
                self.MAGIC,
                self.VERSION,
                self.RECORD_SIZE,
                len(data.records),
                data.dropped,
                data.address_range.base_addr,
                data.address_range.end,
            )
        ]
        chunks.extend(
            self.RECORD.pack(
                record.pc,
                record.length,
                record.hart_id,
                record.kind,
                0,
            )
            for record in data.records
        )
        return b"".join(chunks)

    def decode(self, raw: bytes) -> BlockTraceData:
        """从文件字节串解码轨迹, 校验头部与记录长度."""
        if len(raw) < self.HEADER.size:
            raise TraceFormatError("轨迹文件头不完整")
        (
            magic,
            version,
            record_size,
            count,
            dropped,
            range_base,
            range_end,
        ) = self.HEADER.unpack_from(raw)
        if magic != self.MAGIC:
            raise TraceFormatError("轨迹文件标识不匹配")
        if version != self.VERSION:
            raise TraceFormatError(f"不支持的轨迹版本: {version}")
        if record_size != self.RECORD_SIZE:
            raise TraceFormatError(f"轨迹记录大小不受支持: {record_size}")
        expected = self.HEADER.size + count * record_size
        if len(raw) != expected:
            raise TraceFormatError("轨迹记录长度与头部不一致")
        records = tuple(
            BlockTraceRecord(pc=pc, length=length, hart_id=hart_id, kind=kind)
            for pc, length, hart_id, kind, _pad in self.RECORD.iter_unpack(
                memoryview(raw)[self.HEADER.size :]
            )
        )
        if range_end < range_base:
            raise TraceFormatError("轨迹范围结束地址小于起始地址")
        return BlockTraceData(
            records=records,
            dropped=dropped,
            address_range=AddrRange(
                range_base,
                range_end - range_base,
            ),
        )

    def _path(self) -> Path:
        path = Path(self._target).expanduser()
        raw_target = str(self._target)
        if raw_target.endswith(("/", "\\")) or path.is_dir() or not path.suffix:
            return path / self.DEFAULT_FILENAME
        return path

    def save(self, data: BlockTraceData) -> Path:
        """把轨迹按统一导出规则写入目标文件或目录."""
        path = self._path()
        if self.SUFFIX and not path.name.endswith(self.SUFFIX):
            raise TraceFormatError(f"轨迹文件名须以 {self.SUFFIX} 结尾")
        return export_memory(self.encode(data), path)

    def load(self) -> BlockTraceData:
        """从目标文件读取并解码轨迹."""
        return self.decode(self._path().read_bytes())


__all__ = [
    "BlockTraceArchive",
    "BlockTraceData",
    "TraceFormatError",
]
