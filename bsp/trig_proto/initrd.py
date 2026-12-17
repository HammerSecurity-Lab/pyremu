"""initramfs (newc cpio) 成员读取."""

from __future__ import annotations

import gzip
from pathlib import Path
import zlib

from bsp.trig_proto.consts import (
    CPIO_FILESIZE_OFFSET,
    CPIO_HEADER_SIZE,
    CPIO_HEX_WIDTH,
    CPIO_MAGIC,
    CPIO_NAMESIZE_OFFSET,
)
from pyremu.utils.math import align_up
from pyremu.utils.wrapper import raise_as


def read_initrd_init(initrd: Path) -> bytes:
    """读取 initramfs 中 /init 的内容."""
    raw = initrd.read_bytes()
    with raise_as(
        (OSError, EOFError, zlib.error),
        ValueError(f"initramfs 解压失败: {initrd}"),
    ):
        archive = gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw
    return read_cpio_member(archive, "init")


def read_cpio_member(archive: bytes, target: str) -> bytes:
    offset = 0
    while offset + CPIO_HEADER_SIZE <= len(archive):
        magic = archive[offset : offset + 6]
        if magic not in CPIO_MAGIC:
            raise ValueError("initramfs 不是 newc cpio 格式")
        filesize = _cpio_hex_field(
            archive,
            offset + CPIO_FILESIZE_OFFSET,
        )
        namesize = _cpio_hex_field(
            archive,
            offset + CPIO_NAMESIZE_OFFSET,
        )
        name_start = offset + CPIO_HEADER_SIZE
        name_end = name_start + namesize
        if namesize == 0 or name_end > len(archive):
            raise ValueError("initramfs 成员名长度越界")
        name = archive[name_start:name_end].split(b"\x00", 1)[0]
        data_start = align_up(name_end, 4)
        data_end = data_start + filesize
        if data_end > len(archive):
            raise ValueError("initramfs 成员内容长度越界")
        normalized = name.decode("utf-8", errors="replace")
        while normalized.startswith("./"):
            normalized = normalized[2:]
        if normalized == target:
            return archive[data_start:data_end]
        if normalized == "TRAILER!!!":
            break
        offset = align_up(data_end, 4)
    raise ValueError(f"initramfs 缺少 /{target}")


def _cpio_hex_field(archive: bytes, offset: int) -> int:
    raw = archive[offset : offset + CPIO_HEX_WIDTH]
    return int(raw.decode("ascii"), 16)


__all__ = ["read_cpio_member", "read_initrd_init"]
