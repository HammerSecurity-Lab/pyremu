# SPDX-LICENSE-IDENTIFIER: MIT
"""稀疏页缓冲区的压缩编码."""

from __future__ import annotations

import base64
from typing import BinaryIO
import zlib

from pyremu.utils.compression.codec import make_compressor, PAGE_SIZE

_ZERO_PAGE = bytes(PAGE_SIZE)


def encode_pages(
    stream: BinaryIO,
    buffer: bytearray,
    codec: str = "lzma",
) -> dict:
    """把缓冲区的非零页压缩写入 stream, 返回缓冲区元数据."""
    size = len(buffer)
    page_count = (size + PAGE_SIZE - 1) // PAGE_SIZE
    bitmap = bytearray((page_count + 7) // 8)
    compressor = make_compressor(codec)
    crc = 0
    payload_len = 0

    for page in range(page_count):
        start = page * PAGE_SIZE
        end = min(start + PAGE_SIZE, size)
        length = end - start
        block = bytes(buffer[start:end])
        if block == _ZERO_PAGE[:length]:
            continue
        bitmap[page // 8] |= 1 << (page % 8)
        crc = zlib.crc32(block, crc) & 0xFFFFFFFF
        compressed = compressor.compress(block)
        if compressed:
            stream.write(compressed)
            payload_len += len(compressed)
    tail = compressor.flush()
    if tail:
        stream.write(tail)
        payload_len += len(tail)

    return {
        "codec": codec,
        "page_size": PAGE_SIZE,
        "size": size,
        "present": base64.b64encode(bytes(bitmap)).decode("ascii"),
        "crc32": crc,
        "payload_len": payload_len,
    }


__all__ = ["encode_pages"]
