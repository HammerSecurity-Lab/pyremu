# SPDX-LICENSE-IDENTIFIER: MIT
"""virtio-blk 测试共用的 fixture."""

from __future__ import annotations

from collections.abc import Generator
import os
from pathlib import Path
import tempfile

import pytest

from pyremu.peripheral.virtio.blk import VirtIOBlock
from tests.test_peripheral.virtio_blk.helpers import (
    GUEST_RAM_SIZE,
    to_offset,
)


@pytest.fixture
def guest_ram() -> bytearray:
    """模拟 Guest 物理 RAM."""
    return bytearray(GUEST_RAM_SIZE)


@pytest.fixture
def mem_read(guest_ram: bytearray):
    """mem_read 回调: (pa, size) -> bytes."""

    def _read(pa: int, size: int) -> bytes:
        off = to_offset(pa)
        return bytes(guest_ram[off : off + size])

    return _read


@pytest.fixture
def mem_write(guest_ram: bytearray):
    """mem_write 回调: (pa, data) -> None."""

    def _write(pa: int, data: bytes) -> None:
        off = to_offset(pa)
        guest_ram[off : off + len(data)] = data

    return _write


@pytest.fixture
def disk_image() -> Generator[str, None, None]:
    """临时磁盘镜像文件."""
    fd, path = tempfile.mkstemp(suffix=".img")
    os.close(fd)
    yield path
    Path(path).unlink(missing_ok=True)


@pytest.fixture
def vblk(disk_image: str, mem_read, mem_write) -> VirtIOBlock:
    """创建 virtio-blk 设备."""
    return VirtIOBlock(
        image_path=disk_image, mem_read=mem_read, mem_write=mem_write
    )
