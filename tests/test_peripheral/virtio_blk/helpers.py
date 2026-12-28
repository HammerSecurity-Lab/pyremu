# SPDX-LICENSE-IDENTIFIER: MIT
"""virtio-blk 测试共用的地址与队列构造辅助."""

from __future__ import annotations

import struct

from pyremu.peripheral.consts import (
    VIRTIO_BLK_T_OUT,
    VIRTIO_MMIO_QUEUE_DESC_HIGH,
    VIRTIO_MMIO_QUEUE_DESC_LOW,
    VIRTIO_MMIO_QUEUE_DEVICE_HIGH,
    VIRTIO_MMIO_QUEUE_DEVICE_LOW,
    VIRTIO_MMIO_QUEUE_DRIVER_HIGH,
    VIRTIO_MMIO_QUEUE_DRIVER_LOW,
    VIRTIO_MMIO_QUEUE_NOTIFY,
    VIRTIO_MMIO_QUEUE_NUM,
    VIRTIO_MMIO_QUEUE_READY,
    VIRTIO_MMIO_QUEUE_SEL,
    VRING_DESC_F_NEXT,
    VRING_DESC_F_WRITE,
    VRING_DESC_SIZE,
)
from pyremu.peripheral.virtio.blk import VirtIOBlock
from pyremu.utils.mask import mask32

GUEST_RAM_BASE = 0x8000_0000
GUEST_RAM_SIZE = 16 * 1024 * 1024  # 16 MiB
VBLK_EMU_BASE = 0x1000_5000
Q_DESC_OFF = 0x1000
Q_DRIVER_OFF = 0x2000
Q_DEVICE_OFF = 0x3000
Q_HDR_OFF = 0x4000
Q_DATA_OFF = 0x5000
Q_STATUS_OFF = 0x6000


def make_gpa(offset: int) -> int:
    """将 bytearray 偏移量转为受调试程序的物理地址."""
    return GUEST_RAM_BASE + offset


def to_offset(gpa: int) -> int:
    """将受调试程序的物理地址转回 bytearray 偏移量."""
    return gpa - GUEST_RAM_BASE


def mmio_read(vblk: VirtIOBlock, offset: int) -> int:
    return int.from_bytes(vblk.read(offset, 4), "little")


def mmio_write(vblk: VirtIOBlock, offset: int, val: int) -> None:
    vblk.write(offset, val.to_bytes(4, "little"))


def mmio_write64(vblk: VirtIOBlock, lo_off: int, hi_off: int, val: int) -> None:
    """写入 64-bit 值到一对 32-bit MMIO 寄存器."""
    mmio_write(vblk, lo_off, mask32(val))
    mmio_write(vblk, hi_off, (val >> 32) & 0xFFFF_FFFF)


def setup_virtqueue(
    guest_ram: bytearray,
    qnum: int = 8,
    desc_pa: int | None = None,
    driver_pa: int | None = None,
    device_pa: int | None = None,
) -> tuple[int, int, int]:
    """在 guest_ram 中分配并初始化 virtqueue 结构."""
    del qnum
    if desc_pa is None:
        desc_pa = make_gpa(Q_DESC_OFF)
    if driver_pa is None:
        driver_pa = make_gpa(Q_DRIVER_OFF)
    if device_pa is None:
        device_pa = make_gpa(Q_DEVICE_OFF)
    off_driver = to_offset(driver_pa)
    guest_ram[off_driver : off_driver + 2] = struct.pack("<H", 0)
    guest_ram[off_driver + 2 : off_driver + 4] = struct.pack("<H", 0)
    off_device = to_offset(device_pa)
    guest_ram[off_device : off_device + 2] = struct.pack("<H", 0)
    guest_ram[off_device + 2 : off_device + 4] = struct.pack("<H", 0)
    return desc_pa, driver_pa, device_pa


def write_descriptor(
    guest_ram: bytearray,
    idx: int,
    desc: tuple[int, int, int, int],
    desc_table_pa: int | None = None,
) -> None:
    """向描述符表中写入一个描述符."""
    if desc_table_pa is None:
        desc_table_pa = make_gpa(Q_DESC_OFF)
    addr = to_offset(desc_table_pa) + idx * VRING_DESC_SIZE
    raw = struct.pack("<QIHH", *desc)
    guest_ram[addr : addr + VRING_DESC_SIZE] = raw


def setup_blk_request(
    guest_ram: bytearray,
    hdr: tuple[int, int],
    data: tuple[int, int],
    status_pa: int,
    desc_table_pa: int | None = None,
) -> int:
    """在 guest_ram 中构造一个 virtio-blk 请求描述符链."""
    req_type, sector = hdr
    data_pa, data_len = data
    if desc_table_pa is None:
        desc_table_pa = make_gpa(Q_DESC_OFF)
    desc_table_off = to_offset(desc_table_pa)
    hdr_pa = make_gpa(desc_table_off + 16 * VRING_DESC_SIZE)
    hdr_data = struct.pack("<IIQ", req_type, 0, sector)
    hdr_off = to_offset(hdr_pa)
    guest_ram[hdr_off : hdr_off + 16] = hdr_data
    write_descriptor(
        guest_ram, 0, (hdr_pa, 16, VRING_DESC_F_NEXT, 1), desc_table_pa
    )
    if req_type == VIRTIO_BLK_T_OUT:
        write_descriptor(
            guest_ram,
            1,
            (data_pa, data_len, VRING_DESC_F_NEXT, 2),
            desc_table_pa,
        )
    else:
        flags = VRING_DESC_F_WRITE | VRING_DESC_F_NEXT
        write_descriptor(
            guest_ram,
            1,
            (data_pa, data_len, flags, 2),
            desc_table_pa,
        )
    write_descriptor(
        guest_ram,
        2,
        (status_pa, 1, VRING_DESC_F_WRITE, 0),
        desc_table_pa,
    )
    return 0


def write_avail_entry(
    guest_ram: bytearray,
    ring_idx: int,
    desc_head: int,
    driver_pa: int | None = None,
) -> None:
    """向 available ring 写入一个条目."""
    if driver_pa is None:
        driver_pa = make_gpa(Q_DRIVER_OFF)
    off = to_offset(driver_pa) + 4 + ring_idx * 2
    guest_ram[off : off + 2] = struct.pack("<H", desc_head)


def set_avail_idx(
    guest_ram: bytearray, idx: int, driver_pa: int | None = None
) -> None:
    """设置 available ring 的 idx."""
    if driver_pa is None:
        driver_pa = make_gpa(Q_DRIVER_OFF)
    off = to_offset(driver_pa) + 2
    guest_ram[off : off + 2] = struct.pack("<H", idx)


def submit_avail(
    vblk: VirtIOBlock,
    guest_ram: bytearray,
    desc_head: int = 0,
    ring_idx: int = 0,
    avail_idx: int | None = None,
) -> None:
    """提交描述符链并触发队列处理."""
    write_avail_entry(guest_ram, ring_idx, desc_head)
    idx = avail_idx if avail_idx is not None else ring_idx + 1
    set_avail_idx(guest_ram, idx)
    mmio_write(vblk, VIRTIO_MMIO_QUEUE_NOTIFY, 0)


def configure_queue(
    vblk: VirtIOBlock, qnum: int, desc_pa: int, driver_pa: int, device_pa: int
) -> None:
    """完整配置一个 virtqueue."""
    mmio_write(vblk, VIRTIO_MMIO_QUEUE_SEL, 0)
    mmio_write(vblk, VIRTIO_MMIO_QUEUE_NUM, qnum)
    mmio_write64(
        vblk,
        VIRTIO_MMIO_QUEUE_DESC_LOW,
        VIRTIO_MMIO_QUEUE_DESC_HIGH,
        desc_pa,
    )
    mmio_write64(
        vblk,
        VIRTIO_MMIO_QUEUE_DRIVER_LOW,
        VIRTIO_MMIO_QUEUE_DRIVER_HIGH,
        driver_pa,
    )
    mmio_write64(
        vblk,
        VIRTIO_MMIO_QUEUE_DEVICE_LOW,
        VIRTIO_MMIO_QUEUE_DEVICE_HIGH,
        device_pa,
    )
    mmio_write(vblk, VIRTIO_MMIO_QUEUE_READY, 1)


__all__ = [
    "GUEST_RAM_BASE",
    "GUEST_RAM_SIZE",
    "Q_DATA_OFF",
    "Q_DESC_OFF",
    "Q_DEVICE_OFF",
    "Q_DRIVER_OFF",
    "Q_HDR_OFF",
    "Q_STATUS_OFF",
    "VBLK_EMU_BASE",
    "configure_queue",
    "make_gpa",
    "mmio_read",
    "mmio_write",
    "mmio_write64",
    "set_avail_idx",
    "setup_blk_request",
    "setup_virtqueue",
    "submit_avail",
    "to_offset",
    "write_avail_entry",
    "write_descriptor",
]
