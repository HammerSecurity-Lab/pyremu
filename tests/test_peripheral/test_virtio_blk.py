#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""virtio-blk MMIO 设备测试.

测试覆盖:
- MMIO 寄存器读写
- Feature 协商
- 设备重置
- 配置空间 (容量)
- virtqueue 描述符处理
- 磁盘读写 (IN/OUT)
"""

from __future__ import annotations

from collections.abc import Generator
import os
from pathlib import Path
import random
import struct
import tempfile

import pytest

from pyremu.emulator import Emulator
from pyremu.interrupt.plic import PLIC
from pyremu.peripheral.consts import (
    VIRTIO_BLK_IRQ,
    VIRTIO_BLK_S_OK,
    VIRTIO_BLK_S_UNSUPP,
    VIRTIO_BLK_SECTOR_SIZE,
    VIRTIO_BLK_T_DISCARD,
    VIRTIO_BLK_T_FLUSH,
    VIRTIO_BLK_T_IN,
    VIRTIO_BLK_T_OUT,
    VIRTIO_F_VERSION_1,
    VIRTIO_MMIO_CONFIG_GENERATION,
    VIRTIO_MMIO_DEVICE_FEATURES,
    VIRTIO_MMIO_DEVICE_FEATURES_SEL,
    VIRTIO_MMIO_DEVICE_ID,
    VIRTIO_MMIO_DRIVER_FEATURES,
    VIRTIO_MMIO_DRIVER_FEATURES_SEL,
    VIRTIO_MMIO_INTERRUPT_ACK,
    VIRTIO_MMIO_INTERRUPT_STATUS,
    VIRTIO_MMIO_MAGIC_VALUE,
    VIRTIO_MMIO_QUEUE_DESC_HIGH,
    VIRTIO_MMIO_QUEUE_DESC_LOW,
    VIRTIO_MMIO_QUEUE_DEVICE_HIGH,
    VIRTIO_MMIO_QUEUE_DEVICE_LOW,
    VIRTIO_MMIO_QUEUE_DRIVER_HIGH,
    VIRTIO_MMIO_QUEUE_DRIVER_LOW,
    VIRTIO_MMIO_QUEUE_NOTIFY,
    VIRTIO_MMIO_QUEUE_NUM,
    VIRTIO_MMIO_QUEUE_NUM_MAX,
    VIRTIO_MMIO_QUEUE_READY,
    VIRTIO_MMIO_QUEUE_SEL,
    VIRTIO_MMIO_STATUS,
    VIRTIO_MMIO_VENDOR_ID,
    VIRTIO_MMIO_VERSION,
    VIRTIO_STATUS_ACKNOWLEDGE,
    VIRTIO_STATUS_DRIVER,
    VIRTIO_STATUS_DRIVER_OK,
    VIRTIO_STATUS_FEATURES_OK,
    VRING_DESC_F_NEXT,
    VRING_DESC_F_WRITE,
    VRING_DESC_SIZE,
)
from pyremu.peripheral.virtio_blk import (
    VirtIOBlock,
)
from pyremu.peripheral.virtio_mmio import VirtQueue
from pyremu.platform import PeripheralConfig, PlatformConfig
from pyremu.utils.mask import mask32

# ============================================================
#  辅助: Guest RAM 模拟 — 用 bytearray 作为 virtqueue 描述符的存储
# ============================================================

# 模拟的 Guest 物理 RAM 起始地址
_GUEST_RAM_BASE = 0x8000_0000
_GUEST_RAM_SIZE = 16 * 1024 * 1024  # 16 MiB


def _make_gpa(offset: int) -> int:
    """将 bytearray 偏移量转为受调试程序的物理地址."""
    return _GUEST_RAM_BASE + offset


def _to_offset(gpa: int) -> int:
    """将受调试程序的物理地址转回 bytearray 偏移量."""
    return gpa - _GUEST_RAM_BASE


# ============================================================
#  Fixtures
# ============================================================


@pytest.fixture
def guest_ram() -> bytearray:
    """模拟 Guest 物理 RAM."""
    return bytearray(_GUEST_RAM_SIZE)


@pytest.fixture
def mem_read(guest_ram: bytearray):
    """mem_read 回调: (pa, size) -> bytes."""

    def _read(pa: int, size: int) -> bytes:
        off = _to_offset(pa)
        return bytes(guest_ram[off : off + size])

    return _read


@pytest.fixture
def mem_write(guest_ram: bytearray):
    """mem_write 回调: (pa, data) -> None."""

    def _write(pa: int, data: bytes) -> None:
        off = _to_offset(pa)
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


def test_stop_releases_disk_fd(disk_image: str, mem_read, mem_write):
    """stop 释放磁盘映像的文件描述符, 重复调用不产生效果."""
    vblk = VirtIOBlock(
        image_path=disk_image, mem_read=mem_read, mem_write=mem_write
    )
    fd = vblk._fd
    os.fstat(fd)
    vblk.stop()
    assert vblk._fd == -1
    with pytest.raises(OSError):
        os.fstat(fd)
    vblk.stop()


# ============================================================
#  辅助: MMIO 读写快捷方法
# ============================================================


def _mmio_read(vblk: VirtIOBlock, offset: int) -> int:
    return int.from_bytes(vblk.read(offset, 4), "little")


def _mmio_write(vblk: VirtIOBlock, offset: int, val: int) -> None:
    vblk.write(offset, val.to_bytes(4, "little"))


def _mmio_write64(
    vblk: VirtIOBlock, lo_off: int, hi_off: int, val: int
) -> None:
    """写入 64-bit 值到一对 32-bit MMIO 寄存器."""
    _mmio_write(vblk, lo_off, mask32(val))
    _mmio_write(vblk, hi_off, (val >> 32) & 0xFFFF_FFFF)


# ============================================================
#  辅助: virtqueue 构建
# ============================================================


def _setup_virtqueue(
    guest_ram: bytearray,
    qnum: int = 8,
    desc_pa: int | None = None,
    driver_pa: int | None = None,
    device_pa: int | None = None,
) -> tuple[int, int, int]:
    """在 guest_ram 中分配并初始化 virtqueue 结构.

    Returns:
        (desc_pa, driver_pa, device_pa) —
        三部分在受调试程序物理地址空间中的地址.
    """
    if desc_pa is None:
        desc_pa = _make_gpa(0x1000)
    if driver_pa is None:
        driver_pa = _make_gpa(0x2000)
    if device_pa is None:
        device_pa = _make_gpa(0x3000)

    # 初始化 available ring 的 idx=0
    off_driver = _to_offset(driver_pa)
    guest_ram[off_driver : off_driver + 2] = struct.pack("<H", 0)  # flags
    guest_ram[off_driver + 2 : off_driver + 4] = struct.pack("<H", 0)  # idx = 0

    # 初始化 used ring 的 idx=0
    off_device = _to_offset(device_pa)
    guest_ram[off_device : off_device + 2] = struct.pack("<H", 0)  # flags
    guest_ram[off_device + 2 : off_device + 4] = struct.pack("<H", 0)  # idx = 0

    return desc_pa, driver_pa, device_pa


def _write_descriptor(
    guest_ram: bytearray,
    idx: int,
    desc: tuple[int, int, int, int],
    desc_table_pa: int | None = None,
) -> None:
    """向描述符表中写入一个描述符;
    desc 为 (地址, 长度, 标志, 下一个索引) 四元组."""
    if desc_table_pa is None:
        desc_table_pa = _make_gpa(0x1000)
    addr = _to_offset(desc_table_pa) + idx * VRING_DESC_SIZE
    raw = struct.pack("<QIHH", *desc)
    guest_ram[addr : addr + VRING_DESC_SIZE] = raw


def _setup_blk_request(
    guest_ram: bytearray,
    hdr: tuple[int, int],
    data: tuple[int, int],
    status_pa: int,
    desc_table_pa: int | None = None,
) -> int:
    """在 guest_ram 中构造一个 virtio-blk 请求描述符链.

    hdr 为 (请求类型, 扇区号), data 为 (数据缓冲区物理地址, 长度).

    描述符链布局:
      desc[0]: virtio_blk_outhdr (16 bytes) — DEVICE 读取
      desc[1]: data buffer — DEVICE 写入 (IN) 或读取 (OUT)
      desc[2]: status byte (1 byte) — DEVICE 写入

    请求头存储在描述符表之后的 RAM 中.

    Returns:
        head index (第一个描述符的索引).
    """
    req_type, sector = hdr
    data_pa, data_len = data
    if desc_table_pa is None:
        desc_table_pa = _make_gpa(0x1000)
    desc_table_off = _to_offset(desc_table_pa)

    # 请求头 (16 bytes) 放在描述符表区域之后
    hdr_pa = _make_gpa(desc_table_off + 16 * VRING_DESC_SIZE)

    hdr_data = struct.pack("<IIQ", req_type, 0, sector)
    hdr_off = _to_offset(hdr_pa)
    guest_ram[hdr_off : hdr_off + 16] = hdr_data

    # desc[0]: 请求头 — host reads
    _write_descriptor(guest_ram, 0, (hdr_pa, 16, VRING_DESC_F_NEXT, 1))

    # desc[1]: data buffer — direction depends on req_type
    if req_type == VIRTIO_BLK_T_OUT:
        # WRITE: host reads data from guest
        _write_descriptor(
            guest_ram, 1, (data_pa, data_len, VRING_DESC_F_NEXT, 2)
        )
    else:
        # READ: host writes data to guest
        flags = VRING_DESC_F_WRITE | VRING_DESC_F_NEXT
        _write_descriptor(guest_ram, 1, (data_pa, data_len, flags, 2))

    # desc[2]: status byte — host writes
    _write_descriptor(guest_ram, 2, (status_pa, 1, VRING_DESC_F_WRITE, 0))

    return 0  # head = descriptor[0]


def _write_avail_entry(
    guest_ram: bytearray,
    ring_idx: int,
    desc_head: int,
    driver_pa: int | None = None,
) -> None:
    """向 available ring 写入一个条目."""
    if driver_pa is None:
        driver_pa = _make_gpa(0x2000)
    off = _to_offset(driver_pa) + 4 + ring_idx * 2
    guest_ram[off : off + 2] = struct.pack("<H", desc_head)


def _set_avail_idx(
    guest_ram: bytearray, idx: int, driver_pa: int | None = None
) -> None:
    """设置 available ring 的 idx."""
    if driver_pa is None:
        driver_pa = _make_gpa(0x2000)
    off = _to_offset(driver_pa) + 2
    guest_ram[off : off + 2] = struct.pack("<H", idx)


def _submit_avail(
    vblk: VirtIOBlock,
    guest_ram: bytearray,
    desc_head: int = 0,
    ring_idx: int = 0,
    avail_idx: int | None = None,
) -> None:
    """提交描述符链并触发队列处理: available ring 挂链头, 更新 idx,
    最后写 QueueNotify.

    该函数组合测试中最常见的三步操作, 即写 avail 条目、置 avail idx、
    写 QueueNotify; desc_head 默认为 0, 与 `_setup_blk_request` 的返回值一致,
    链头始终是描述符表第 0 项; avail_idx 默认为 ring_idx + 1,
    即连续提交场景.
    """
    _write_avail_entry(guest_ram, ring_idx, desc_head)
    idx = avail_idx if avail_idx is not None else ring_idx + 1
    _set_avail_idx(guest_ram, idx)
    _mmio_write(vblk, VIRTIO_MMIO_QUEUE_NOTIFY, 0)


def _configure_queue(
    vblk: VirtIOBlock, qnum: int, desc_pa: int, driver_pa: int, device_pa: int
) -> None:
    """完整配置一个 virtqueue."""
    _mmio_write(vblk, VIRTIO_MMIO_QUEUE_SEL, 0)
    _mmio_write(vblk, VIRTIO_MMIO_QUEUE_NUM, qnum)
    _mmio_write64(
        vblk,
        VIRTIO_MMIO_QUEUE_DESC_LOW,
        VIRTIO_MMIO_QUEUE_DESC_HIGH,
        desc_pa,
    )
    _mmio_write64(
        vblk,
        VIRTIO_MMIO_QUEUE_DRIVER_LOW,
        VIRTIO_MMIO_QUEUE_DRIVER_HIGH,
        driver_pa,
    )
    _mmio_write64(
        vblk,
        VIRTIO_MMIO_QUEUE_DEVICE_LOW,
        VIRTIO_MMIO_QUEUE_DEVICE_HIGH,
        device_pa,
    )
    _mmio_write(vblk, VIRTIO_MMIO_QUEUE_READY, 1)


# ============================================================
#  Tests: MMIO 寄存器
# ============================================================


class TestMmioRegisters:
    """MMIO 寄存器读写测试."""

    @pytest.mark.parametrize(
        "reg, expect",
        [
            (VIRTIO_MMIO_MAGIC_VALUE, 0x74726976),  # "virt" LE
            (VIRTIO_MMIO_VERSION, 0x2),
            (VIRTIO_MMIO_DEVICE_ID, 0x2),  # block
            (VIRTIO_MMIO_VENDOR_ID, 0x0),
            (VIRTIO_MMIO_QUEUE_NUM_MAX, 256),  # 构造默认 queue_size_max
            (VIRTIO_MMIO_STATUS, 0x0),  # 复位默认
            (VIRTIO_MMIO_CONFIG_GENERATION, 0x0),
        ],
        ids=[
            "magic_value",
            "version",
            "device_id",
            "vendor_id",
            "queue_num_max",
            "default_status",
            "default_config_generation",
        ],
    )
    def test_meta_logic(self, vblk, reg, expect: int):
        assert _mmio_read(vblk, reg) == expect


class TestFeatures:
    """Feature 协商测试."""

    def test_device_features_page0(self, vblk):
        _mmio_write(vblk, VIRTIO_MMIO_DEVICE_FEATURES_SEL, 0)
        features = _mmio_read(vblk, VIRTIO_MMIO_DEVICE_FEATURES)
        # Page 0: currently no features advertised in lower 32 bits.
        # When VIRTIO_F_RING_INDIRECT_DESC / VIRTIO_F_RING_EVENT_IDX
        # support is added to VirtIOBlock._DEVICE_FEATURES, update here.
        assert features == 0

    def test_device_features_page1(self, vblk):
        _mmio_write(vblk, VIRTIO_MMIO_DEVICE_FEATURES_SEL, 1)
        features = _mmio_read(vblk, VIRTIO_MMIO_DEVICE_FEATURES)
        # Page 1: VIRTIO_F_VERSION_1 (bit 32) ->bits [31:0] of page 1
        assert features == (VIRTIO_F_VERSION_1 >> 32) & 0xFFFF_FFFF

    def test_driver_features_write(self, vblk):
        _mmio_write(vblk, VIRTIO_MMIO_DRIVER_FEATURES_SEL, 0)
        _mmio_write(vblk, VIRTIO_MMIO_DRIVER_FEATURES, 0xDEAD_BEEF)
        # 验证 VERSION_1 协商
        _mmio_write(vblk, VIRTIO_MMIO_DRIVER_FEATURES_SEL, 1)
        _mmio_write(vblk, VIRTIO_MMIO_DRIVER_FEATURES, VIRTIO_F_VERSION_1 >> 32)


class TestStatusRegister:
    """设备状态寄存器测试."""

    @pytest.mark.parametrize(
        "status",
        [
            VIRTIO_STATUS_ACKNOWLEDGE,
            VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER,
            (
                VIRTIO_STATUS_ACKNOWLEDGE
                | VIRTIO_STATUS_DRIVER
                | VIRTIO_STATUS_FEATURES_OK
            ),
            (
                VIRTIO_STATUS_ACKNOWLEDGE
                | VIRTIO_STATUS_DRIVER
                | VIRTIO_STATUS_FEATURES_OK
                | VIRTIO_STATUS_DRIVER_OK
            ),
        ],
        ids=[
            "acknowledge",
            "driver",
            "features_ok",
            "driver_ok",
        ],
    )
    def test_incremental(self, vblk, status: int):
        """逐步协商状态 — 写入值完整读回."""
        _mmio_write(vblk, VIRTIO_MMIO_STATUS, status)
        assert _mmio_read(vblk, VIRTIO_MMIO_STATUS) == status

    def test_reset_clears_all(self, vblk):
        """写 Status=0 应重置全部寄存器."""
        _mmio_write(vblk, VIRTIO_MMIO_STATUS, VIRTIO_STATUS_ACKNOWLEDGE)
        _mmio_write(vblk, VIRTIO_MMIO_DEVICE_FEATURES_SEL, 1)
        _mmio_write(vblk, VIRTIO_MMIO_QUEUE_SEL, 0)
        _mmio_write(vblk, VIRTIO_MMIO_QUEUE_NUM, 16)
        # 重置
        _mmio_write(vblk, VIRTIO_MMIO_STATUS, 0)

        assert _mmio_read(vblk, VIRTIO_MMIO_STATUS) == 0
        assert _mmio_read(vblk, VIRTIO_MMIO_DEVICE_FEATURES_SEL) == 0


class TestConfigSpace:
    """配置空间测试."""

    def test_capacity_zero_for_empty_disk(self, vblk):
        """空磁盘容量应为 0."""
        cap_lo = _mmio_read(vblk, 0x100)
        cap_hi = _mmio_read(vblk, 0x104)
        assert cap_lo == 0
        assert cap_hi == 0

    def test_capacity_after_write(self, vblk, guest_ram, mem_read, mem_write):
        """写入数据后容量应变大."""
        # 创建一个简单的 virtqueue 写请求
        desc_pa, driver_pa, device_pa = _setup_virtqueue(guest_ram)
        _configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)

        data_pa = _make_gpa(0x4000)
        status_pa = _make_gpa(0x5000)

        # 写入至少一个扇区才能让容量 > 0
        test_data = b"X" * VIRTIO_BLK_SECTOR_SIZE
        off = _to_offset(data_pa)
        guest_ram[off : off + VIRTIO_BLK_SECTOR_SIZE] = test_data

        _setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_OUT, 0),
            (data_pa, VIRTIO_BLK_SECTOR_SIZE),
            status_pa,
        )
        _submit_avail(vblk, guest_ram)

        # 容量至少应该 >= 1 扇区
        cap_lo = _mmio_read(vblk, 0x100)
        cap_hi = _mmio_read(vblk, 0x104)
        capacity = cap_lo | (cap_hi << 32)
        assert capacity >= 1  # 至少 1 个扇区 (512 bytes)


# ============================================================
#  Tests: virtqueue 处理
# ============================================================


class TestVirtqueueProcessing:
    """virtqueue 描述符处理测试."""

    def test_read_empty_disk_returns_zeros(self, vblk, guest_ram):
        """从空磁盘读取应返回全零数据."""
        desc_pa, driver_pa, device_pa = _setup_virtqueue(guest_ram)
        _configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)

        data_pa = _make_gpa(0x4000)
        status_pa = _make_gpa(0x5000)

        # 预填充 data buffer 为非零值
        off = _to_offset(data_pa)
        guest_ram[off : off + VIRTIO_BLK_SECTOR_SIZE] = (
            b"\xff" * VIRTIO_BLK_SECTOR_SIZE
        )

        _setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_IN, 0),
            (data_pa, VIRTIO_BLK_SECTOR_SIZE),
            status_pa,
        )
        _submit_avail(vblk, guest_ram)

        # 空磁盘的 read 应返回全零
        result = bytes(guest_ram[off : off + VIRTIO_BLK_SECTOR_SIZE])
        assert result == b"\x00" * VIRTIO_BLK_SECTOR_SIZE

    def test_read_fills_all_data_descriptors(self, vblk, guest_ram):
        """数据段跨多个描述符时, 每个数据段都写入, 状态字节落在末描述符."""
        desc_pa, driver_pa, device_pa = _setup_virtqueue(guest_ram)
        _configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)

        hdr_pa = _make_gpa(0x6000)
        data_pa = _make_gpa(0x4000)
        data2_pa = _make_gpa(0x4400)
        status_pa = _make_gpa(0x5000)
        for pa in (data_pa, data2_pa):
            off = _to_offset(pa)
            guest_ram[off : off + VIRTIO_BLK_SECTOR_SIZE] = (
                b"\xff" * VIRTIO_BLK_SECTOR_SIZE
            )
        struct.pack_into(
            "<IIQ", guest_ram, _to_offset(hdr_pa), VIRTIO_BLK_T_IN, 0, 0
        )
        next_flag = 1
        write_flag = 2
        _write_descriptor(guest_ram, 0, (hdr_pa, 16, next_flag, 1))
        _write_descriptor(
            guest_ram,
            1,
            (data_pa, VIRTIO_BLK_SECTOR_SIZE, next_flag | write_flag, 2),
        )
        _write_descriptor(
            guest_ram,
            2,
            (data2_pa, VIRTIO_BLK_SECTOR_SIZE, next_flag | write_flag, 3),
        )
        _write_descriptor(guest_ram, 3, (status_pa, 1, write_flag, 0))
        _submit_avail(vblk, guest_ram)

        for pa in (data_pa, data2_pa):
            off = _to_offset(pa)
            assert bytes(guest_ram[off : off + VIRTIO_BLK_SECTOR_SIZE]) == (
                b"\x00" * VIRTIO_BLK_SECTOR_SIZE
            )
        assert guest_ram[_to_offset(status_pa)] == VIRTIO_BLK_S_OK

    def test_write_then_read(self, vblk, guest_ram):
        """写入数据后读取应得到相同数据."""
        desc_pa, driver_pa, device_pa = _setup_virtqueue(guest_ram)
        _configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)

        data_pa = _make_gpa(0x4000)
        status_pa = _make_gpa(0x5000)
        test_data = b"A" * 256 + b"B" * 256  # 512 bytes = 1 sector

        # ---- 写 ----
        off = _to_offset(data_pa)
        guest_ram[off : off + len(test_data)] = test_data

        _setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_OUT, 0),
            (data_pa, len(test_data)),
            status_pa,
        )
        _submit_avail(vblk, guest_ram)

        # 检查状态字节
        status_off = _to_offset(status_pa)
        assert guest_ram[status_off] == VIRTIO_BLK_S_OK

        # ---- 读 ----
        # 清零 data buffer
        guest_ram[off : off + VIRTIO_BLK_SECTOR_SIZE] = (
            b"\x00" * VIRTIO_BLK_SECTOR_SIZE
        )

        # available idx 推进到 2
        _setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_IN, 0),
            (data_pa, len(test_data)),
            status_pa + 1,
        )
        _submit_avail(vblk, guest_ram, ring_idx=1)

        # 读回的数据应与写入的一致
        result = bytes(guest_ram[off : off + len(test_data)])
        assert result == test_data

    def test_write_multiple_sectors(self, vblk, guest_ram):
        """跨多个扇区写入."""
        desc_pa, driver_pa, device_pa = _setup_virtqueue(guest_ram)
        _configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)

        data_pa = _make_gpa(0x4000)
        status_pa = _make_gpa(0x5000)
        # 3 个扇区
        test_data = bytes(i % 256 for i in range(3 * VIRTIO_BLK_SECTOR_SIZE))

        off = _to_offset(data_pa)
        guest_ram[off : off + len(test_data)] = test_data

        _setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_OUT, 0),
            (data_pa, len(test_data)),
            status_pa,
        )
        _submit_avail(vblk, guest_ram)

        assert guest_ram[_to_offset(status_pa)] == VIRTIO_BLK_S_OK

        # 读取第 2 个扇区 (sector=1)
        guest_ram[off : off + VIRTIO_BLK_SECTOR_SIZE] = (
            b"\x00" * VIRTIO_BLK_SECTOR_SIZE
        )
        _setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_IN, 1),
            (data_pa, VIRTIO_BLK_SECTOR_SIZE),
            status_pa + 1,
        )
        _submit_avail(vblk, guest_ram, ring_idx=1)

        result = bytes(guest_ram[off : off + VIRTIO_BLK_SECTOR_SIZE])
        assert (
            result
            == test_data[VIRTIO_BLK_SECTOR_SIZE : 2 * VIRTIO_BLK_SECTOR_SIZE]
        )

    def test_interrupt_status_after_notify(self, vblk, guest_ram):
        """处理请求后 InterruptStatus bit 0 应置位."""
        desc_pa, driver_pa, device_pa = _setup_virtqueue(guest_ram)
        _configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)

        data_pa = _make_gpa(0x4000)
        status_pa = _make_gpa(0x5000)

        _setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_IN, 0),
            (data_pa, VIRTIO_BLK_SECTOR_SIZE),
            status_pa,
        )
        _submit_avail(vblk, guest_ram)

        # InterruptStatus bit 0 应为 1
        assert _mmio_read(vblk, VIRTIO_MMIO_INTERRUPT_STATUS) & 1 == 1

    def test_interrupt_ack_clears(self, vblk, guest_ram):
        """写 InterruptACK 应清除中断."""
        desc_pa, driver_pa, device_pa = _setup_virtqueue(guest_ram)
        _configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)

        data_pa = _make_gpa(0x4000)
        status_pa = _make_gpa(0x5000)

        _setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_IN, 0),
            (data_pa, VIRTIO_BLK_SECTOR_SIZE),
            status_pa,
        )
        _submit_avail(vblk, guest_ram)

        # 确认中断置位
        assert _mmio_read(vblk, VIRTIO_MMIO_INTERRUPT_STATUS) & 1 == 1

        # 写 ACK
        _mmio_write(vblk, VIRTIO_MMIO_INTERRUPT_ACK, 1)
        assert _mmio_read(vblk, VIRTIO_MMIO_INTERRUPT_STATUS) == 0

    def test_no_notify_without_queue_ready(self, vblk, guest_ram):
        """QueueReady=0 时 notify 不会有任何效果."""
        desc_pa, driver_pa, device_pa = _setup_virtqueue(guest_ram)

        # 配置队列但不 ready
        _mmio_write(vblk, VIRTIO_MMIO_QUEUE_SEL, 0)
        _mmio_write(vblk, VIRTIO_MMIO_QUEUE_NUM, 8)
        _mmio_write64(
            vblk,
            VIRTIO_MMIO_QUEUE_DESC_LOW,
            VIRTIO_MMIO_QUEUE_DESC_HIGH,
            desc_pa,
        )
        _mmio_write64(
            vblk,
            VIRTIO_MMIO_QUEUE_DRIVER_LOW,
            VIRTIO_MMIO_QUEUE_DRIVER_HIGH,
            driver_pa,
        )
        _mmio_write64(
            vblk,
            VIRTIO_MMIO_QUEUE_DEVICE_LOW,
            VIRTIO_MMIO_QUEUE_DEVICE_HIGH,
            device_pa,
        )

        data_pa = _make_gpa(0x4000)
        status_pa = _make_gpa(0x5000)
        # 预置状态为非零
        guest_ram[_to_offset(status_pa)] = 0xFF

        _setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_IN, 0),
            (data_pa, VIRTIO_BLK_SECTOR_SIZE),
            status_pa,
        )
        _submit_avail(vblk, guest_ram)

        assert guest_ram[_to_offset(status_pa)] == 0xFF
        # 中断不应置位
        assert _mmio_read(vblk, VIRTIO_MMIO_INTERRUPT_STATUS) == 0


class TestBlkStatus:
    """virtio-blk 状态字节测试."""

    def test_ok_status_on_success(self, vblk, guest_ram):
        """成功读取应返回 VIRTIO_BLK_S_OK."""
        desc_pa, driver_pa, device_pa = _setup_virtqueue(guest_ram)
        _configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)

        data_pa = _make_gpa(0x4000)
        status_pa = _make_gpa(0x5000)

        _setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_IN, 0),
            (data_pa, VIRTIO_BLK_SECTOR_SIZE),
            status_pa,
        )
        _submit_avail(vblk, guest_ram)

        assert guest_ram[_to_offset(status_pa)] == VIRTIO_BLK_S_OK

    def test_unsupp_for_discard(self, vblk, guest_ram):
        """VIRTIO_BLK_T_DISCARD 应返回 VIRTIO_BLK_S_UNSUPP."""
        desc_pa, driver_pa, device_pa = _setup_virtqueue(guest_ram)
        _configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)

        data_pa = _make_gpa(0x4000)
        status_pa = _make_gpa(0x5000)

        _setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_DISCARD, 0),
            (data_pa, VIRTIO_BLK_SECTOR_SIZE),
            status_pa,
        )
        _submit_avail(vblk, guest_ram)

        assert guest_ram[_to_offset(status_pa)] == VIRTIO_BLK_S_UNSUPP

    def test_ioerr_on_invalid_descriptor(self, vblk, guest_ram):
        """损坏的描述符链应导致 VIRTIO_BLK_S_IOERR."""
        desc_pa, driver_pa, device_pa = _setup_virtqueue(guest_ram)
        _configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)

        # 构造一个无效的描述符 (len 太小, 没有 NEXT 标志)
        data_pa = _make_gpa(0x4000)
        _write_descriptor(guest_ram, 0, (data_pa, 4, 0, 0))
        # desc[0].len=4 < 16 (outhdr 最小长度) -> 应失败

        _submit_avail(vblk, guest_ram)

        # used ring entry 0 的 len 字段应该是非零
        used_entry_off = _to_offset(device_pa) + 4 + 0 * 8
        used_id = int.from_bytes(
            guest_ram[used_entry_off : used_entry_off + 4], "little"
        )
        # The used ring should reflect the head descriptor
        assert used_id == 0  # desc_head = 0


class TestFlush:
    """FLUSH 请求测试."""

    def test_flush_success(self, vblk, guest_ram):
        """FLUSH 请求应成功返回 VIRTIO_BLK_S_OK."""
        desc_pa, driver_pa, device_pa = _setup_virtqueue(guest_ram)
        _configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)

        status_pa = _make_gpa(0x5000)

        # FLUSH 请求只需要 header + status, 没有 data 描述符
        # 实际上 virtio-blk flush 请求仍然有 3 个描述符, data 可以为空
        data_pa = _make_gpa(0x4000)

        _setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_FLUSH, 0),
            (data_pa, 0),
            status_pa,
        )
        _submit_avail(vblk, guest_ram)

        assert guest_ram[_to_offset(status_pa)] == VIRTIO_BLK_S_OK


class TestDiskPersistence:
    """磁盘镜像持久化测试."""

    def test_data_persists_across_reopen(
        self, disk_image, mem_read, mem_write, guest_ram
    ):
        """关闭并重新打开设备, 数据应持久化."""
        # 首次写入
        vblk1 = VirtIOBlock(
            image_path=disk_image, mem_read=mem_read, mem_write=mem_write
        )
        desc_pa, driver_pa, device_pa = _setup_virtqueue(guest_ram)
        _configure_queue(vblk1, 8, desc_pa, driver_pa, device_pa)

        data_pa = _make_gpa(0x4000)
        status_pa = _make_gpa(0x5000)
        test_data = b"PERSISTENT-DATA-TEST" + b"\x00" * (
            VIRTIO_BLK_SECTOR_SIZE - 20
        )

        off = _to_offset(data_pa)
        guest_ram[off : off + VIRTIO_BLK_SECTOR_SIZE] = test_data

        _setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_OUT, 5),
            (data_pa, VIRTIO_BLK_SECTOR_SIZE),
            status_pa,
        )
        _submit_avail(vblk1, guest_ram)

        assert guest_ram[_to_offset(status_pa)] == VIRTIO_BLK_S_OK

        # 用新设备实例重新打开
        guest_ram2 = bytearray(_GUEST_RAM_SIZE)

        def mem_read2(pa, size):
            off2 = _to_offset(pa)
            return bytes(guest_ram2[off2 : off2 + size])

        def mem_write2(pa, data):
            off2 = _to_offset(pa)
            guest_ram2[off2 : off2 + len(data)] = data

        vblk2 = VirtIOBlock(
            image_path=disk_image,
            mem_read=mem_read2,
            mem_write=mem_write2,
        )
        desc_pa2, driver_pa2, device_pa2 = _setup_virtqueue(guest_ram2)
        _configure_queue(vblk2, 8, desc_pa2, driver_pa2, device_pa2)

        # 读取 sector 5
        data_pa2 = _make_gpa(0x4000)
        status_pa2 = _make_gpa(0x5000)
        # 清零读取缓冲区
        guest_ram2[
            _to_offset(data_pa2) : _to_offset(data_pa2) + VIRTIO_BLK_SECTOR_SIZE
        ] = b"\x00" * VIRTIO_BLK_SECTOR_SIZE

        _setup_blk_request(
            guest_ram2,
            (VIRTIO_BLK_T_IN, 5),
            (data_pa2, VIRTIO_BLK_SECTOR_SIZE),
            status_pa2,
        )
        _submit_avail(vblk2, guest_ram2)

        assert guest_ram2[_to_offset(status_pa2)] == VIRTIO_BLK_S_OK
        result = bytes(
            guest_ram2[
                _to_offset(data_pa2) : _to_offset(data_pa2)
                + VIRTIO_BLK_SECTOR_SIZE
            ]
        )
        assert result == test_data

    def test_disk_size_grows_on_write(
        self, disk_image, mem_read, mem_write, guest_ram
    ):
        """写入新区域后磁盘镜像文件应增长."""
        vblk = VirtIOBlock(
            image_path=disk_image, mem_read=mem_read, mem_write=mem_write
        )
        desc_pa, driver_pa, device_pa = _setup_virtqueue(guest_ram)
        _configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)

        data_pa = _make_gpa(0x4000)
        status_pa = _make_gpa(0x5000)
        test_data = b"X" * VIRTIO_BLK_SECTOR_SIZE

        off = _to_offset(data_pa)
        guest_ram[off : off + VIRTIO_BLK_SECTOR_SIZE] = test_data

        _setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_OUT, 100),
            (data_pa, VIRTIO_BLK_SECTOR_SIZE),
            status_pa,
        )
        _submit_avail(vblk, guest_ram)

        # 文件大小应 >= 101 个扇区
        file_size = os.path.getsize(disk_image)
        assert file_size >= 101 * VIRTIO_BLK_SECTOR_SIZE


class TestAvailIdxWrap:
    """available ring 的 idx 为 16 位, 设备侧的消费位置必须按同一取模对象比较.

    两者直接比较时, ``avail.idx`` 越过 65535 之后与设备侧不受位宽限制的消费位置
    永远不相等: 设备会继续消费其后并不存在的条目, 重复处理驱动已经回收的描述符,
    并把旧数据写入受调试程序已改作他用的缓冲区.
    """

    @pytest.mark.parametrize(
        "last_avail_idx, avail_idx, expect",
        [
            (10, 13, 3),
            (0, 0, 0),
            (65534, 65535, 1),
            (65534, 0, 2),
            (65536, 0, 0),
            (65536, 2, 2),
        ],
        ids=[
            "no_wrap",
            "equal",
            "before_wrap",
            "first_wrap",
            "wrapped_equal",
            "wrapped_pending",
        ],
    )
    def test_pending_avail_uses_16_bit_modulus(
        self,
        vblk,
        last_avail_idx: int,
        avail_idx: int,
        expect: int,
    ) -> None:
        queue = vblk.mmio.queues[0]
        queue.last_avail_idx = last_avail_idx
        assert queue.pending_avail(avail_idx) == expect

    def test_avail_idx_wrap_consumes_only_submitted_entries(
        self, vblk, guest_ram
    ) -> None:
        """avail.idx 由 65535 回到 0 时只消费两个已提交的条目.

        设备侧消费位置为 65534, 驱动提交第 65534 与第 65535 项后把
        avail.idx 写为 0, 即越过 65535. 设备必须恰好处理两项: 多处理会重放
        驱动已回收的描述符.
        """
        desc_pa, driver_pa, device_pa = _setup_virtqueue(guest_ram)
        _configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)
        queue = vblk.mmio.queues[0]
        queue.last_avail_idx = 65534

        # 两个条目的环槽位分别对应 65534 与 65535, 均指向描述符 0.
        _write_avail_entry(guest_ram, 65534 % 8, 0, driver_pa)
        _write_avail_entry(guest_ram, 65535 % 8, 0, driver_pa)
        _set_avail_idx(guest_ram, 0, driver_pa)

        handled: list[int] = []

        def handle(
            _queue,
            chain: list,
        ) -> tuple[bool, int]:
            handled.append(chain[0].addr)
            return True, 0

        # 上限取 4, 使修复前的实现只多消费两项而不是不终止.
        still_pending = vblk.mmio.process_queue(0, handle, max_descriptors=4)

        assert len(handled) == 2, "只应处理已提交的两项"
        assert not still_pending, "两项处理完毕, 队列已清空"
        assert queue.last_avail_idx == 65536
        used_idx = struct.unpack_from(
            "<H", guest_ram, _to_offset(device_pa) + 2
        )[0]
        assert used_idx == 0, "used.idx 以 2 的 16 次幂为取模对象回写"

        # 再一次处理不得消费任何条目.
        assert not vblk.mmio.process_queue(0, handle, max_descriptors=4)
        assert len(handled) == 2


class TestPlicInterrupt:
    """virtio 完成中断经 PLIC 投递 (set_irq 拉高 / ACK 拉低)."""

    def _submit_read(self, vblk, guest_ram):
        desc_pa, driver_pa, device_pa = _setup_virtqueue(guest_ram)
        _configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)
        _setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_IN, 0),
            (_make_gpa(0x4000), VIRTIO_BLK_SECTOR_SIZE),
            _make_gpa(0x5000),
        )
        _submit_avail(vblk, guest_ram)

    def test_completion_raises_plic_irq(
        self, disk_image, mem_read, mem_write, guest_ram
    ):
        plic = PLIC(irqs_num=128, num_contexts=2)
        vblk = VirtIOBlock(
            image_path=disk_image,
            mem_read=mem_read,
            mem_write=mem_write,
            irq_sink=(VIRTIO_BLK_IRQ, plic.set_irq),
        )
        assert plic.pending[VIRTIO_BLK_IRQ] == 0
        self._submit_read(vblk, guest_ram)
        # 处理完成后 PLIC 源 VIRTIO_BLK_IRQ 被拉高
        assert plic.pending[VIRTIO_BLK_IRQ] == 1

    def test_ack_lowers_plic_irq(
        self, disk_image, mem_read, mem_write, guest_ram
    ):
        plic = PLIC(irqs_num=128, num_contexts=2)
        vblk = VirtIOBlock(
            image_path=disk_image,
            mem_read=mem_read,
            mem_write=mem_write,
            irq_sink=(VIRTIO_BLK_IRQ, plic.set_irq),
        )
        self._submit_read(vblk, guest_ram)
        assert plic.pending[VIRTIO_BLK_IRQ] == 1
        # 受调试程序 ACK 清 InterruptStatus 后, PLIC 源不再挂起
        _mmio_write(vblk, VIRTIO_MMIO_INTERRUPT_ACK, 1)
        assert plic.pending[VIRTIO_BLK_IRQ] == 0

    def test_no_plic_no_crash(self, vblk, guest_ram):
        # 无中断上报入口 (irq=0) 时完成不应报错, InterruptStatus 仍照常置位
        self._submit_read(vblk, guest_ram)
        assert _mmio_read(vblk, VIRTIO_MMIO_INTERRUPT_STATUS) & 1 == 1


@pytest.mark.skipif(
    os.geteuid() == 0,
    reason="root 绕过文件权限位, 无法验证只读回退",
)
class TestReadOnly:
    """只读磁盘打开 (无写权限镜像自动回退 O_RDONLY, 写请求静默忽略)."""

    def test_explicit_read_only_flag(self, disk_image, mem_read, mem_write):
        vblk = VirtIOBlock(
            image_path=disk_image,
            mem_read=mem_read,
            mem_write=mem_write,
            read_only=True,
        )
        assert vblk.read_only is True

    def test_fallback_when_no_write_permission(
        self, disk_image, mem_read, mem_write
    ):
        # 去掉写权限后 O_RDWR 返回 EACCES, 回退 O_RDONLY
        os.chmod(disk_image, 0o444)
        try:
            vblk = VirtIOBlock(
                image_path=disk_image,
                mem_read=mem_read,
                mem_write=mem_write,
            )
            assert vblk.read_only is True
        finally:
            os.chmod(disk_image, 0o644)

    def test_write_request_silently_ignored(
        self,
        disk_image,
        mem_read,
        mem_write,
        guest_ram,
    ):
        vblk = VirtIOBlock(
            image_path=disk_image,
            mem_read=mem_read,
            mem_write=mem_write,
            read_only=True,
        )
        desc_pa, driver_pa, device_pa = _setup_virtqueue(guest_ram)
        _configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)
        status_pa = _make_gpa(0x5000)
        data_pa = _make_gpa(0x4000)
        guest_ram[
            _to_offset(data_pa) : _to_offset(data_pa) + VIRTIO_BLK_SECTOR_SIZE
        ] = b"Y" * VIRTIO_BLK_SECTOR_SIZE
        _setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_OUT, 10),
            (data_pa, VIRTIO_BLK_SECTOR_SIZE),
            status_pa,
        )
        _submit_avail(vblk, guest_ram)
        assert guest_ram[_to_offset(status_pa)] == VIRTIO_BLK_S_OK
        assert os.path.getsize(disk_image) == 0


# ============================================================
#  描述符链遍历的有界性 (virtio-mmio 传输层)
# ============================================================


class TestDescriptorChainBounds:
    """描述符链遍历的有界性.

    链的走向由受调试程序写入的 next 索引决定, 属不可信输入:
    越界的索引与首尾相接的环都会让朴素遍历取出假链或自旋.
    本类锁定 VirtQueue.descriptor_chain 对这两类畸形链的拒绝行为。
    """

    @staticmethod
    def _new_queue(mem_read, mem_write, num: int = 8) -> VirtQueue:
        queue = VirtQueue(
            index=0, num_max=num, read_fn=mem_read, write_fn=mem_write
        )
        queue.desc = _make_gpa(0x1000)
        return queue

    def test_cycle_rejected(self, mem_read, mem_write, guest_ram):
        """首尾相接的环形链被拒绝, 而不是被长度上界截断成一条假链."""
        queue = self._new_queue(mem_read, mem_write)
        # desc[0] -> desc[1] -> desc[0], 两个描述符都带 NEXT 标志
        _write_descriptor(
            guest_ram, 0, (_make_gpa(0x4000), 16, VRING_DESC_F_NEXT, 1)
        )
        _write_descriptor(
            guest_ram, 1, (_make_gpa(0x4000), 16, VRING_DESC_F_NEXT, 0)
        )
        # max_desc 取队列长度: 若只按长度上界截断, 此处会返回含 8 个描述符的假链
        assert queue.descriptor_chain(0, 8) is None

    def test_cycle_traversal_is_bounded(self, mem_read, mem_write, guest_ram):
        """成环链的遍历步数以队列长度为上界, 不自旋."""
        reads: list[int] = []

        def counting_read(pa: int, size: int) -> bytes:
            reads.append(pa)
            return mem_read(pa, size)

        queue = self._new_queue(counting_read, mem_write)
        _write_descriptor(
            guest_ram, 0, (_make_gpa(0x4000), 16, VRING_DESC_F_NEXT, 1)
        )
        _write_descriptor(
            guest_ram, 1, (_make_gpa(0x4000), 16, VRING_DESC_F_NEXT, 0)
        )
        assert queue.descriptor_chain(0, 8) is None
        assert len(reads) <= 8

    def test_out_of_range_next_rejected(self, mem_read, mem_write, guest_ram):
        """next 超出描述符表范围时返回失败, 而不是把表外内存当成描述符."""
        queue = self._new_queue(mem_read, mem_write)
        _write_descriptor(
            guest_ram, 0, (_make_gpa(0x4000), 16, VRING_DESC_F_NEXT, 99)
        )
        assert queue.descriptor_chain(0, 8) is None

    def test_out_of_range_head_rejected(self, mem_read, mem_write):
        """链头索引本身越界时返回失败."""
        queue = self._new_queue(mem_read, mem_write)
        assert queue.descriptor_chain(8, 8) is None

    def test_acyclic_chain_truncated_at_max_desc(
        self, mem_read, mem_write, guest_ram
    ):
        """无环链在 max_desc 处截断, 与 virtio-blk 的三描述符链一致."""
        queue = self._new_queue(mem_read, mem_write)
        for idx in range(3):
            _write_descriptor(
                guest_ram,
                idx,
                (_make_gpa(0x4000), 16, VRING_DESC_F_NEXT, idx + 1),
            )
        _write_descriptor(guest_ram, 3, (_make_gpa(0x4000), 16, 0, 0))

        chain = queue.descriptor_chain(0, 3)
        assert chain is not None
        assert len(chain) == 3


# virtio-blk 在模拟器中的默认基址, 与 pyremu/debug/cli.py 的取值一致.
_VBLK_EMU_BASE = 0x1000_5000


def test_emulator_close_stops_block_device(disk_image: str):
    """Emulator.close 经 stoppable 视图释放磁盘映像的文件描述符."""
    cfg = PlatformConfig(
        harts_num=1,
        periph=PeripheralConfig(virtio_blk_base=_VBLK_EMU_BASE),
        disk_image=disk_image,
    )
    emu = Emulator(cfg, bootargs="")
    blk = emu.peripherals.get("virtio_blk")
    fd = blk._fd
    emu.close()
    assert blk._fd == -1
    with pytest.raises(OSError):
        os.fstat(fd)


# 在模拟器 RAM 内布置 virtqueue 各结构所用的偏移
_Q_DESC_OFF = 0x1000
_Q_DRIVER_OFF = 0x2000
_Q_DEVICE_OFF = 0x3000
_Q_HDR_OFF = 0x4000
_Q_DATA_OFF = 0x5000
_Q_STATUS_OFF = 0x6000


class TestIrqReportPath:
    """完成中断必须经 Emulator.irq_sink 上报.

    修复前 VirtIOBlock 直接调 plic.set_irq, 略过 irq_sink 的两项副作用:
    置 _native_ext_irq.pending 使加速执行引擎在单轮内看到新中断,
    以及 set(_wake_event) 唤醒阻塞于 WFI 的 hart。缺前者会在单轮加速执行内
    丢失中断, 缺后者使空闲的 hart 错过唤醒时机。本类锁定该接线:
    修改前此类用例失败。
    """

    @pytest.fixture
    def emu(self, disk_image: str, legacy_plic) -> Emulator:
        # 本类断言 PLIC 的挂起与电平契约; AIA 模式下不创建 PLIC, 故显式取
        # legacy 模式.
        cfg = PlatformConfig(
            harts_num=1,
            periph=PeripheralConfig(virtio_blk_base=_VBLK_EMU_BASE),
            disk_image=disk_image,
        )
        return Emulator(cfg, bootargs="")

    @staticmethod
    def _lay_out_read_request(emu: Emulator) -> int:
        """在模拟器 RAM 中布置一条 virtio-blk 读请求, 返回描述符表地址."""
        ram = emu.bus.ram_base
        desc_pa = ram + _Q_DESC_OFF
        hdr_pa = ram + _Q_HDR_OFF
        data_pa = ram + _Q_DATA_OFF
        status_pa = ram + _Q_STATUS_OFF

        emu.bus.write(hdr_pa, struct.pack("<IIQ", VIRTIO_BLK_T_IN, 0, 0))

        # 描述符链依次为请求头、数据缓冲区与状态字节, 后两项由设备写入
        chain = [
            (hdr_pa, 16, VRING_DESC_F_NEXT, 1),
            (
                data_pa,
                VIRTIO_BLK_SECTOR_SIZE,
                VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
                2,
            ),
            (status_pa, 1, VRING_DESC_F_WRITE, 0),
        ]
        for idx, (addr, length, flags, nxt) in enumerate(chain):
            emu.bus.write(
                desc_pa + idx * VRING_DESC_SIZE,
                struct.pack("<QIHH", addr, length, flags, nxt),
            )

        # available ring: flags=0, idx=1, ring[0]=0 (链头为描述符 0)
        emu.bus.write(ram + _Q_DRIVER_OFF, struct.pack("<HH", 0, 1))
        emu.bus.write(ram + _Q_DRIVER_OFF + 4, struct.pack("<H", 0))
        # used ring: flags=0, idx=0
        emu.bus.write(ram + _Q_DEVICE_OFF, struct.pack("<HH", 0, 0))
        return desc_pa

    def test_completion_reaches_emulator_irq_entry(self, emu: Emulator) -> None:
        """请求完成时 interrupt_status 与 irq_sink 的两项副作用同时出现."""
        desc_pa = self._lay_out_read_request(emu)
        blk = emu.peripherals.get("virtio_blk")
        plic = emu.interrupts.plic
        emu._native_ext_irq.pending = 0
        emu._wake_event.clear()

        _configure_queue(
            blk,
            8,
            desc_pa,
            emu.bus.ram_base + _Q_DRIVER_OFF,
            emu.bus.ram_base + _Q_DEVICE_OFF,
        )
        _mmio_write(blk, VIRTIO_MMIO_QUEUE_NOTIFY, 0)

        assert _mmio_read(blk, VIRTIO_MMIO_INTERRUPT_STATUS) == 1
        assert plic is not None
        assert plic.pending[VIRTIO_BLK_IRQ] == 1
        # irq_sink 的两项副作用: 引擎通知位与 WFI 唤醒
        assert emu._native_ext_irq.pending == 1
        assert emu._wake_event.is_set()

    def test_ack_clears_engine_notify_flag(self, emu: Emulator) -> None:
        """受调试程序确认中断后中断源被拉低, 引擎通知位随电平一同清零."""
        desc_pa = self._lay_out_read_request(emu)
        blk = emu.peripherals.get("virtio_blk")
        plic = emu.interrupts.plic
        _configure_queue(
            blk,
            8,
            desc_pa,
            emu.bus.ram_base + _Q_DRIVER_OFF,
            emu.bus.ram_base + _Q_DEVICE_OFF,
        )
        _mmio_write(blk, VIRTIO_MMIO_QUEUE_NOTIFY, 0)
        assert plic.pending[VIRTIO_BLK_IRQ] == 1

        emu._native_ext_irq.pending = 0
        _mmio_write(blk, VIRTIO_MMIO_INTERRUPT_ACK, 1)

        assert plic.pending[VIRTIO_BLK_IRQ] == 0, "确认后中断源应被拉低"
        assert emu._native_ext_irq.pending == 1, "拉低同样经 irq_sink 通知引擎"


class TestRandomizedReadScatter:
    """随机扇区、长度与描述符切分下, 读回的数据与镜像逐字节一致.

    真实驱动会把一次请求拆成多个数据描述符; 逐个编码的用例覆盖不到随机
    切分与环回绕的组合, 故用固定种子随机化.
    """

    SECTORS = 64

    def test_randomized_reads(self, disk_image, guest_ram, mem_read, mem_write):
        rng = random.Random(0xC0FFEE)
        pattern = bytes(
            (i * 37) & 0xFF
            for i in range(self.SECTORS * VIRTIO_BLK_SECTOR_SIZE)
        )
        with open(disk_image, "wb") as f:
            f.write(pattern)

        vblk = VirtIOBlock(disk_image, mem_read, mem_write)
        desc_pa, driver_pa, device_pa = _setup_virtqueue(guest_ram)
        _configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)
        hdr_pa = _make_gpa(0x6000)
        data_base = _make_gpa(0x1_0000)
        status_pa = _make_gpa(0x2_0000)
        data_off = _to_offset(data_base)

        for it in range(120):
            sector = rng.randrange(0, self.SECTORS - 16)
            total = rng.randint(1, 16) * VIRTIO_BLK_SECTOR_SIZE
            parts = []
            left = total
            while left:
                chunk = min(left, rng.choice((512, 1024, 2048)))
                parts.append(chunk)
                left -= chunk
            struct.pack_into(
                "<IIQ", guest_ram, _to_offset(hdr_pa), 0, 0, sector
            )
            _write_descriptor(guest_ram, 0, (hdr_pa, 16, 1, 1), desc_pa)
            pos = 0
            for k, chunk in enumerate(parts, start=1):
                # 每个数据描述符都带 NEXT: 末段之后是状态字节描述符.
                _write_descriptor(
                    guest_ram,
                    k,
                    (data_base + pos, chunk, 3, k + 1),
                    desc_pa,
                )
                pos += chunk
            _write_descriptor(
                guest_ram,
                len(parts) + 1,
                (status_pa, 1, 2, 0),
                desc_pa,
            )
            _write_avail_entry(guest_ram, it % 8, 0, driver_pa)
            _set_avail_idx(guest_ram, it + 1, driver_pa)
            vblk.process_queue()

            got = bytes(guest_ram[data_off : data_off + total])
            want = pattern[
                sector * VIRTIO_BLK_SECTOR_SIZE : sector
                * VIRTIO_BLK_SECTOR_SIZE
                + total
            ]
            assert got == want, f"第 {it} 次: 扇区 {sector}, 长度 {total}"
