# SPDX-LICENSE-IDENTIFIER: MIT
"""稀疏页压缩使用的格式选择与压缩器工厂."""

from __future__ import annotations

import lzma
import zlib

PAGE_SIZE = 65536
CODECS = ("lzma", "zlib")


class CodecError(RuntimeError):
    """压缩格式非法、编解码失败或校验不匹配."""


def make_compressor(codec: str):
    """按名称创建压缩器."""
    if codec == "lzma":
        return lzma.LZMACompressor(format=lzma.FORMAT_XZ, preset=6)
    if codec == "zlib":
        return zlib.compressobj(level=6)
    raise CodecError(f"未知压缩算法: {codec}")


def make_decompressor(codec: str):
    """按名称创建解压器."""
    if codec == "lzma":
        return lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
    if codec == "zlib":
        return zlib.decompressobj()
    raise CodecError(f"未知压缩算法: {codec}")


__all__ = [
    "CODECS",
    "CodecError",
    "PAGE_SIZE",
    "make_compressor",
    "make_decompressor",
]
