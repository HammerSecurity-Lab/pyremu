# SPDX-LICENSE-IDENTIFIER: MIT
"""快照文件的写入、读取与路径校验."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
from typing import TYPE_CHECKING

from pyremu.basic_types import BytesValues
from pyremu.basic_types.exceptions import (
    SnapshotError,
    SnapshotPlatformMismatchError,
)
from pyremu.snapshot.header import (
    HEADER_SIZE,
    SnapshotHeader,
    VERSION,
)
from pyremu.snapshot.platform import PlatformFingerprint
from pyremu.snapshot.state import EmulatorState
from pyremu.utils.compression import (
    apply_pages,
    CodecError,
    CODECS,
    decode_pages,
    encode_pages,
    restore_pages,
)
from pyremu.utils.file_ops import resolve_file_target
from pyremu.utils.wrapper import raise_as

if TYPE_CHECKING:
    from pyremu.emulator import Emulator


class SnapshotArchive:
    """快照文件的写入与读取."""

    def __init__(self, path: Path) -> None:
        with raise_as(
            ValueError,
            SnapshotError(
                "快照路径非法: 须为绝对路径且指向普通 .snap 文件, 不能是目录"
            ),
        ):
            self._path = resolve_file_target(path, ".snap")

    @property
    def path(self) -> Path:
        """规范化后的快照文件绝对路径."""
        return self._path

    def save(self, emu: Emulator, codec: str = "lzma") -> None:
        """保存快照; 先写同目录临时文件, 完成后再替换目标路径."""
        if codec not in CODECS:
            raise ValueError(f"未知压缩算法: {codec}")
        emu.bus.flush_l2()
        metadata = {
            "platform": PlatformFingerprint.capture(emu).to_dict(),
            "state": EmulatorState.capture(emu).to_dict(),
            "ram": {},
        }
        fd, temp_name = tempfile.mkstemp(
            dir=str(self._path.parent),
            prefix=f"{self._path.name}.",
            suffix=".tmp",
        )
        os.close(fd)
        temp_path = Path(temp_name)
        try:
            self._write_file(emu, codec, metadata, temp_path)
        except BaseException:
            temp_path.unlink(missing_ok=True)
            raise
        os.replace(temp_path, self._path)

    def _write_file(
        self,
        emu: Emulator,
        codec: str,
        metadata: dict,
        path: Path,
    ) -> None:
        with path.open("wb") as stream:
            stream.write(SnapshotHeader(VERSION, 0, 0).encode())
            metadata["ram"] = encode_pages(
                stream, emu.bus.ram_buffer, codec=codec
            )
            raw_meta = self._encode_metadata(metadata)
            meta_offset = stream.tell()
            stream.write(raw_meta)
            stream.seek(0)
            stream.write(
                SnapshotHeader(VERSION, meta_offset, len(raw_meta)).encode()
            )
            stream.flush()
            os.fsync(stream.fileno())

    def read_metadata(self) -> dict:
        """读取并解码快照元数据, 不校验平台也不恢复内存."""
        if not self._path.is_file():
            raise SnapshotError(f"快照文件不存在: {self._path}")
        with self._path.open("rb") as stream:
            header = SnapshotHeader.decode(stream.read(HEADER_SIZE))
            stream.seek(0, 2)
            if header.metadata_offset + header.metadata_length > stream.tell():
                raise SnapshotError("快照文件被截断")
            raw_meta = self._read_metadata(stream, header)
        return self._decode_metadata(raw_meta)

    def read_template(self) -> SnapshotTemplate:
        """读取并解码快照模板, 供同一快照多次恢复到不同的模拟器实例."""
        if not self._path.is_file():
            raise SnapshotError(f"快照文件不存在: {self._path}")
        with self._path.open("rb") as stream:
            header = SnapshotHeader.decode(stream.read(HEADER_SIZE))
            stream.seek(0, 2)
            if header.metadata_offset + header.metadata_length > stream.tell():
                raise SnapshotError("快照文件被截断")
            raw_meta = self._read_metadata(stream, header)
            metadata = self._decode_metadata(raw_meta)
            ram_meta = metadata.get("ram")
            if not isinstance(ram_meta, dict):
                raise SnapshotError("快照缺少主存元数据")
            payload_len = header.metadata_offset - HEADER_SIZE
            stream.seek(HEADER_SIZE)
            with raise_as(CodecError, SnapshotError("主存快照数据损坏")):
                chunks = decode_pages(
                    stream,
                    payload_len,
                    int(ram_meta.get("size", 0)),
                    ram_meta,
                )
        return SnapshotTemplate(metadata, chunks)

    def load(self, emu: Emulator) -> None:
        """读取快照并恢复到 emu; 平台不匹配或内容损坏时抛出 SnapshotError."""
        if not self._path.is_file():
            raise SnapshotError(f"快照文件不存在: {self._path}")
        with self._path.open("rb") as stream:
            header = SnapshotHeader.decode(stream.read(HEADER_SIZE))
            stream.seek(0, 2)
            if header.metadata_offset + header.metadata_length > stream.tell():
                raise SnapshotError("快照文件被截断")
            raw_meta = self._read_metadata(stream, header)
            metadata = self._decode_metadata(raw_meta)
            self._check_platform(emu, metadata)
            state = EmulatorState.from_dict(metadata.get("state"))
            ram_meta = metadata.get("ram")
            if not isinstance(ram_meta, dict):
                raise SnapshotError("快照缺少主存元数据")
            payload_len = header.metadata_offset - HEADER_SIZE
            stream.seek(HEADER_SIZE)
            with raise_as(CodecError, SnapshotError("主存快照数据损坏")):
                restore_pages(stream, payload_len, emu.bus.ram_buffer, ram_meta)
            state.restore(emu)

    @staticmethod
    def _encode_metadata(metadata: dict) -> bytes:
        return json.dumps(
            metadata,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

    @staticmethod
    def _check_platform(emu: Emulator, metadata: dict) -> None:
        expected = PlatformFingerprint.capture(emu).to_dict()
        saved = metadata.get("platform")
        if not isinstance(saved, dict):
            raise SnapshotError("快照平台信息缺失或格式非法")
        saved = PlatformFingerprint.canonicalize_saved(saved)
        diffs = PlatformFingerprint.describe_differences(
            "platform", saved, expected
        )
        if diffs:
            raise SnapshotPlatformMismatchError(tuple(diffs))

    @staticmethod
    def _decode_metadata(raw: bytes) -> dict:
        with raise_as(
            (UnicodeDecodeError, json.JSONDecodeError),
            SnapshotError("快照元数据无法解码"),
        ):
            data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise SnapshotError("快照元数据必须是对象")
        return data

    @staticmethod
    def _read_metadata(stream, header: SnapshotHeader) -> bytes:
        stream.seek(header.metadata_offset)
        raw_meta = stream.read(header.metadata_length)
        if len(raw_meta) != header.metadata_length:
            raise SnapshotError("快照元数据不完整")
        return raw_meta


class SnapshotTemplate:
    """已解码的快照模板; 快照页数据只读, 可重复恢复到不同模拟器."""

    def __init__(self, metadata: dict, pages: BytesValues) -> None:
        self._metadata = metadata
        self._pages = pages

    @classmethod
    def load(cls, path: Path) -> SnapshotTemplate:
        """从快照文件读取并解码模板."""
        return SnapshotArchive(path).read_template()

    @property
    def platform_config(self) -> dict:
        platform = self._metadata.get("platform")
        config = platform.get("config") if isinstance(platform, dict) else None
        if not isinstance(config, dict):
            raise SnapshotError("快照缺少平台配置")
        return config

    def restore(self, emu: Emulator) -> None:
        """把模板状态恢复到 emu; 平台不匹配或页数据不匹配时抛出异常."""
        SnapshotArchive._check_platform(emu, self._metadata)
        ram_meta = self._metadata.get("ram")
        if not isinstance(ram_meta, dict):
            raise SnapshotError("快照缺少主存元数据")
        state = EmulatorState.from_dict(self._metadata.get("state"))
        with raise_as(CodecError, SnapshotError("主存快照数据损坏")):
            apply_pages(emu.bus.ram_buffer, ram_meta, self._pages)
        state.restore(emu)


__all__ = ["SnapshotArchive", "SnapshotTemplate"]
