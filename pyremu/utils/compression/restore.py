# SPDX-LICENSE-IDENTIFIER: MIT
"""稀疏页缓冲区的解压与恢复."""

from __future__ import annotations

import base64
from typing import BinaryIO
import zlib

from pyremu.basic_types import BytesValues, IntPair
from pyremu.basic_types.exceptions import CodecError
from pyremu.utils.compression.codec import (
    make_decompressor,
    PAGE_SIZE,
)
from pyremu.utils.wrapper import raise_as

_READ_CHUNK = 65536
_CLEAR_CHUNK = 1 << 20

PageRange = IntPair
PageRanges = list[PageRange]
PageChunks = BytesValues


def _present_pages(meta: dict, buffer_size: int) -> PageRanges:
    page_size = int(meta.get("page_size", 0))
    if page_size != PAGE_SIZE:
        raise CodecError(f"缓冲区页大小不受支持: {page_size}")
    if int(meta.get("size", 0)) != buffer_size:
        raise CodecError("缓冲区大小与当前平台不一致")
    with raise_as(ValueError, CodecError("缓冲区页位图非法")):
        bitmap = base64.b64decode(str(meta.get("present", "")), validate=True)
    page_count = (buffer_size + PAGE_SIZE - 1) // PAGE_SIZE
    expected = (page_count + 7) // 8
    if len(bitmap) != expected:
        raise CodecError("页位图长度与缓冲区大小不一致")
    pages: PageRanges = []
    for page in range(page_count):
        if bitmap[page // 8] & (1 << (page % 8)):
            start = page * PAGE_SIZE
            length = min(PAGE_SIZE, buffer_size - start)
            pages.append((start, length))
    return pages


def _clear_buffer(buffer: bytearray) -> None:
    zero = bytes(_CLEAR_CHUNK)
    for offset in range(0, len(buffer), _CLEAR_CHUNK):
        count = min(_CLEAR_CHUNK, len(buffer) - offset)
        buffer[offset : offset + count] = zero[:count]


class _PageCollector:
    """把解压后的连续字节按页切分并收集, 同时累计 CRC32."""

    def __init__(self, pages: PageRanges) -> None:
        self._lengths = [length for _start, length in pages]
        self._pending = bytearray()
        self._chunks: list[bytes] = []
        self._page_index = 0
        self.crc = 0

    @property
    def chunks(self) -> PageChunks:
        return tuple(self._chunks)

    def write(self, data: bytes) -> None:
        self._pending.extend(data)
        position = 0
        while self._page_index < len(self._lengths):
            length = self._lengths[self._page_index]
            if len(self._pending) - position < length:
                break
            chunk = bytes(self._pending[position : position + length])
            position += length
            self._chunks.append(chunk)
            self.crc = zlib.crc32(chunk, self.crc) & 0xFFFFFFFF
            self._page_index += 1
        if position:
            del self._pending[:position]

    def is_complete(self) -> bool:
        return not self._pending and self._page_index == len(self._lengths)


def decode_pages(
    stream: BinaryIO,
    payload_len: int,
    buffer_size: int,
    meta: dict,
) -> PageChunks:
    """解压稀疏页数据并按页块返回, 校验长度与 CRC32."""
    pages = _present_pages(meta, buffer_size)
    if int(meta.get("payload_len", -1)) != payload_len:
        raise CodecError("缓冲区压缩数据长度与元数据不一致")
    codec = str(meta.get("codec", ""))
    decompressor = make_decompressor(codec)
    expected_crc = int(meta.get("crc32", 0)) & 0xFFFFFFFF
    collector = _PageCollector(pages)
    remaining = payload_len
    try:
        while remaining > 0:
            chunk = stream.read(min(_READ_CHUNK, remaining))
            if not chunk:
                raise CodecError("缓冲区压缩数据不足")
            remaining -= len(chunk)
            output = decompressor.decompress(chunk)
            if output:
                collector.write(output)
        if codec == "zlib":
            flush_output = decompressor.flush()
            if flush_output:
                collector.write(flush_output)
        if not decompressor.eof:
            raise CodecError("缓冲区压缩数据不完整")
    except CodecError:
        raise
    except Exception as exc:
        raise CodecError(f"缓冲区压缩数据无法解压: {exc}") from exc
    if not collector.is_complete():
        raise CodecError("缓冲区压缩数据长度与页位图不一致")
    if collector.crc != expected_crc:
        raise CodecError("缓冲区校验和与元数据不一致")
    return collector.chunks


def apply_pages(
    buffer: bytearray,
    meta: dict,
    chunks: PageChunks,
) -> None:
    """把已解码的页块写回 buffer, 并清除其余位置."""
    pages = _present_pages(meta, len(buffer))
    if len(chunks) != len(pages):
        raise CodecError("已解码页块数量与页位图不一致")
    _clear_buffer(buffer)
    for (start, length), chunk in zip(pages, chunks):
        if len(chunk) != length:
            raise CodecError("已解码页块长度与页大小不一致")
        buffer[start : start + length] = chunk


def restore_pages(
    stream: BinaryIO,
    payload_len: int,
    buffer: bytearray,
    meta: dict,
) -> None:
    """从 stream 读取压缩缓冲区并写入 buffer, 校验长度与 CRC32."""
    chunks = decode_pages(stream, payload_len, len(buffer), meta)
    apply_pages(buffer, meta, chunks)


__all__ = ["restore_pages"]
