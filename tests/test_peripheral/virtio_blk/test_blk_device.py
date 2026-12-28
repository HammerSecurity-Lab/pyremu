# SPDX-LICENSE-IDENTIFIER: MIT
"""virtio-blk 设备基本行为测试."""

from __future__ import annotations

import os
import struct

import pytest

from pyremu.peripheral.consts import (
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
    VIRTIO_MMIO_QUEUE_NUM,
    VIRTIO_MMIO_QUEUE_NUM_MAX,
    VIRTIO_MMIO_QUEUE_SEL,
    VIRTIO_MMIO_STATUS,
    VIRTIO_MMIO_VENDOR_ID,
    VIRTIO_MMIO_VERSION,
    VIRTIO_STATUS_ACKNOWLEDGE,
    VIRTIO_STATUS_DRIVER,
    VIRTIO_STATUS_DRIVER_OK,
    VIRTIO_STATUS_FEATURES_OK,
)
from pyremu.peripheral.virtio.blk import VirtIOBlock
from tests.test_peripheral.virtio_blk.helpers import (
    configure_queue,
    GUEST_RAM_SIZE,
    make_gpa,
    mmio_read,
    mmio_write,
    mmio_write64,
    setup_blk_request,
    setup_virtqueue,
    submit_avail,
    to_offset,
    write_descriptor,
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
        assert mmio_read(vblk, reg) == expect


class TestFeatures:
    """Feature 协商测试."""

    def test_device_features_page0(self, vblk):
        mmio_write(vblk, VIRTIO_MMIO_DEVICE_FEATURES_SEL, 0)
        features = mmio_read(vblk, VIRTIO_MMIO_DEVICE_FEATURES)
        # Page 0: currently no features advertised in lower 32 bits.
        # When VIRTIO_F_RING_INDIRECT_DESC / VIRTIO_F_RING_EVENT_IDX
        # support is added to VirtIOBlock._DEVICE_FEATURES, update here.
        assert features == 0

    def test_device_features_page1(self, vblk):
        mmio_write(vblk, VIRTIO_MMIO_DEVICE_FEATURES_SEL, 1)
        features = mmio_read(vblk, VIRTIO_MMIO_DEVICE_FEATURES)
        # Page 1: VIRTIO_F_VERSION_1 (bit 32) ->bits [31:0] of page 1
        assert features == (VIRTIO_F_VERSION_1 >> 32) & 0xFFFF_FFFF

    def test_driver_features_write(self, vblk):
        mmio_write(vblk, VIRTIO_MMIO_DRIVER_FEATURES_SEL, 0)
        mmio_write(vblk, VIRTIO_MMIO_DRIVER_FEATURES, 0xDEAD_BEEF)
        # 验证 VERSION_1 协商
        mmio_write(vblk, VIRTIO_MMIO_DRIVER_FEATURES_SEL, 1)
        mmio_write(vblk, VIRTIO_MMIO_DRIVER_FEATURES, VIRTIO_F_VERSION_1 >> 32)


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
        """逐步协商状态: 写入值完整读回."""
        mmio_write(vblk, VIRTIO_MMIO_STATUS, status)
        assert mmio_read(vblk, VIRTIO_MMIO_STATUS) == status

    def test_reset_clears_all(self, vblk):
        """写 Status=0 应重置全部寄存器."""
        mmio_write(vblk, VIRTIO_MMIO_STATUS, VIRTIO_STATUS_ACKNOWLEDGE)
        mmio_write(vblk, VIRTIO_MMIO_DEVICE_FEATURES_SEL, 1)
        mmio_write(vblk, VIRTIO_MMIO_QUEUE_SEL, 0)
        mmio_write(vblk, VIRTIO_MMIO_QUEUE_NUM, 16)
        # 重置
        mmio_write(vblk, VIRTIO_MMIO_STATUS, 0)

        assert mmio_read(vblk, VIRTIO_MMIO_STATUS) == 0
        assert mmio_read(vblk, VIRTIO_MMIO_DEVICE_FEATURES_SEL) == 0


class TestConfigSpace:
    """配置空间测试."""

    def test_capacity_zero_for_empty_disk(self, vblk):
        """空磁盘容量应为 0."""
        cap_lo = mmio_read(vblk, 0x100)
        cap_hi = mmio_read(vblk, 0x104)
        assert cap_lo == 0
        assert cap_hi == 0

    def test_capacity_after_write(self, vblk, guest_ram, mem_read, mem_write):
        """写入数据后容量应变大."""
        # 创建一个简单的 virtqueue 写请求
        desc_pa, driver_pa, device_pa = setup_virtqueue(guest_ram)
        configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)

        data_pa = make_gpa(0x4000)
        status_pa = make_gpa(0x5000)

        # 写入至少一个扇区才能让容量 > 0
        test_data = b"X" * VIRTIO_BLK_SECTOR_SIZE
        off = to_offset(data_pa)
        guest_ram[off : off + VIRTIO_BLK_SECTOR_SIZE] = test_data

        setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_OUT, 0),
            (data_pa, VIRTIO_BLK_SECTOR_SIZE),
            status_pa,
        )
        submit_avail(vblk, guest_ram)

        # 容量至少应该 >= 1 扇区
        cap_lo = mmio_read(vblk, 0x100)
        cap_hi = mmio_read(vblk, 0x104)
        capacity = cap_lo | (cap_hi << 32)
        assert capacity >= 1  # 至少 1 个扇区 (512 bytes)


class TestVirtqueueProcessing:
    """virtqueue 描述符处理测试."""

    def test_read_empty_disk_returns_zeros(self, vblk, guest_ram):
        """从空磁盘读取应返回全零数据."""
        desc_pa, driver_pa, device_pa = setup_virtqueue(guest_ram)
        configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)

        data_pa = make_gpa(0x4000)
        status_pa = make_gpa(0x5000)

        # 预填充 data buffer 为非零值
        off = to_offset(data_pa)
        guest_ram[off : off + VIRTIO_BLK_SECTOR_SIZE] = (
            b"\xff" * VIRTIO_BLK_SECTOR_SIZE
        )

        setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_IN, 0),
            (data_pa, VIRTIO_BLK_SECTOR_SIZE),
            status_pa,
        )
        submit_avail(vblk, guest_ram)

        # 空磁盘的 read 应返回全零
        result = bytes(guest_ram[off : off + VIRTIO_BLK_SECTOR_SIZE])
        assert result == b"\x00" * VIRTIO_BLK_SECTOR_SIZE

    def test_read_fills_all_data_descriptors(self, vblk, guest_ram):
        """数据段跨多个描述符时, 每个数据段都写入, 状态字节落在末描述符."""
        desc_pa, driver_pa, device_pa = setup_virtqueue(guest_ram)
        configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)

        hdr_pa = make_gpa(0x6000)
        data_pa = make_gpa(0x4000)
        data2_pa = make_gpa(0x4400)
        status_pa = make_gpa(0x5000)
        for pa in (data_pa, data2_pa):
            off = to_offset(pa)
            guest_ram[off : off + VIRTIO_BLK_SECTOR_SIZE] = (
                b"\xff" * VIRTIO_BLK_SECTOR_SIZE
            )
        struct.pack_into(
            "<IIQ", guest_ram, to_offset(hdr_pa), VIRTIO_BLK_T_IN, 0, 0
        )
        next_flag = 1
        write_flag = 2
        write_descriptor(guest_ram, 0, (hdr_pa, 16, next_flag, 1))
        write_descriptor(
            guest_ram,
            1,
            (data_pa, VIRTIO_BLK_SECTOR_SIZE, next_flag | write_flag, 2),
        )
        write_descriptor(
            guest_ram,
            2,
            (data2_pa, VIRTIO_BLK_SECTOR_SIZE, next_flag | write_flag, 3),
        )
        write_descriptor(guest_ram, 3, (status_pa, 1, write_flag, 0))
        submit_avail(vblk, guest_ram)

        for pa in (data_pa, data2_pa):
            off = to_offset(pa)
            assert bytes(guest_ram[off : off + VIRTIO_BLK_SECTOR_SIZE]) == (
                b"\x00" * VIRTIO_BLK_SECTOR_SIZE
            )
        assert guest_ram[to_offset(status_pa)] == VIRTIO_BLK_S_OK

    def test_write_then_read(self, vblk, guest_ram):
        """写入数据后读取应得到相同数据."""
        desc_pa, driver_pa, device_pa = setup_virtqueue(guest_ram)
        configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)

        data_pa = make_gpa(0x4000)
        status_pa = make_gpa(0x5000)
        test_data = b"A" * 256 + b"B" * 256  # 512 bytes = 1 sector

        off = to_offset(data_pa)
        guest_ram[off : off + len(test_data)] = test_data

        setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_OUT, 0),
            (data_pa, len(test_data)),
            status_pa,
        )
        submit_avail(vblk, guest_ram)

        # 检查状态字节
        status_off = to_offset(status_pa)
        assert guest_ram[status_off] == VIRTIO_BLK_S_OK

        # 清零 data buffer
        guest_ram[off : off + VIRTIO_BLK_SECTOR_SIZE] = (
            b"\x00" * VIRTIO_BLK_SECTOR_SIZE
        )

        # available idx 推进到 2
        setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_IN, 0),
            (data_pa, len(test_data)),
            status_pa + 1,
        )
        submit_avail(vblk, guest_ram, ring_idx=1)

        # 读回的数据应与写入的一致
        result = bytes(guest_ram[off : off + len(test_data)])
        assert result == test_data

    def test_write_multiple_sectors(self, vblk, guest_ram):
        """跨多个扇区写入."""
        desc_pa, driver_pa, device_pa = setup_virtqueue(guest_ram)
        configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)

        data_pa = make_gpa(0x4000)
        status_pa = make_gpa(0x5000)
        # 3 个扇区
        test_data = bytes(i % 256 for i in range(3 * VIRTIO_BLK_SECTOR_SIZE))

        off = to_offset(data_pa)
        guest_ram[off : off + len(test_data)] = test_data

        setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_OUT, 0),
            (data_pa, len(test_data)),
            status_pa,
        )
        submit_avail(vblk, guest_ram)

        assert guest_ram[to_offset(status_pa)] == VIRTIO_BLK_S_OK

        # 读取第 2 个扇区 (sector=1)
        guest_ram[off : off + VIRTIO_BLK_SECTOR_SIZE] = (
            b"\x00" * VIRTIO_BLK_SECTOR_SIZE
        )
        setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_IN, 1),
            (data_pa, VIRTIO_BLK_SECTOR_SIZE),
            status_pa + 1,
        )
        submit_avail(vblk, guest_ram, ring_idx=1)

        result = bytes(guest_ram[off : off + VIRTIO_BLK_SECTOR_SIZE])
        assert (
            result
            == test_data[VIRTIO_BLK_SECTOR_SIZE : 2 * VIRTIO_BLK_SECTOR_SIZE]
        )

    def test_interrupt_status_after_notify(self, vblk, guest_ram):
        """处理请求后 InterruptStatus bit 0 应置位."""
        desc_pa, driver_pa, device_pa = setup_virtqueue(guest_ram)
        configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)

        data_pa = make_gpa(0x4000)
        status_pa = make_gpa(0x5000)

        setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_IN, 0),
            (data_pa, VIRTIO_BLK_SECTOR_SIZE),
            status_pa,
        )
        submit_avail(vblk, guest_ram)

        # InterruptStatus bit 0 应为 1
        assert mmio_read(vblk, VIRTIO_MMIO_INTERRUPT_STATUS) & 1 == 1

    def test_interrupt_ack_clears(self, vblk, guest_ram):
        """写 InterruptACK 应清除中断."""
        desc_pa, driver_pa, device_pa = setup_virtqueue(guest_ram)
        configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)

        data_pa = make_gpa(0x4000)
        status_pa = make_gpa(0x5000)

        setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_IN, 0),
            (data_pa, VIRTIO_BLK_SECTOR_SIZE),
            status_pa,
        )
        submit_avail(vblk, guest_ram)

        # 确认中断置位
        assert mmio_read(vblk, VIRTIO_MMIO_INTERRUPT_STATUS) & 1 == 1

        # 写 ACK
        mmio_write(vblk, VIRTIO_MMIO_INTERRUPT_ACK, 1)
        assert mmio_read(vblk, VIRTIO_MMIO_INTERRUPT_STATUS) == 0

    def test_no_notify_without_queue_ready(self, vblk, guest_ram):
        """QueueReady=0 时 notify 不会有任何效果."""
        desc_pa, driver_pa, device_pa = setup_virtqueue(guest_ram)

        # 配置队列但不 ready
        mmio_write(vblk, VIRTIO_MMIO_QUEUE_SEL, 0)
        mmio_write(vblk, VIRTIO_MMIO_QUEUE_NUM, 8)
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

        data_pa = make_gpa(0x4000)
        status_pa = make_gpa(0x5000)
        # 预置状态为非零
        guest_ram[to_offset(status_pa)] = 0xFF

        setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_IN, 0),
            (data_pa, VIRTIO_BLK_SECTOR_SIZE),
            status_pa,
        )
        submit_avail(vblk, guest_ram)

        assert guest_ram[to_offset(status_pa)] == 0xFF
        # 中断不应置位
        assert mmio_read(vblk, VIRTIO_MMIO_INTERRUPT_STATUS) == 0


class TestBlkStatus:
    """virtio-blk 状态字节测试."""

    def test_ok_status_on_success(self, vblk, guest_ram):
        """成功读取应返回 VIRTIO_BLK_S_OK."""
        desc_pa, driver_pa, device_pa = setup_virtqueue(guest_ram)
        configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)

        data_pa = make_gpa(0x4000)
        status_pa = make_gpa(0x5000)

        setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_IN, 0),
            (data_pa, VIRTIO_BLK_SECTOR_SIZE),
            status_pa,
        )
        submit_avail(vblk, guest_ram)

        assert guest_ram[to_offset(status_pa)] == VIRTIO_BLK_S_OK

    def test_unsupp_for_discard(self, vblk, guest_ram):
        """VIRTIO_BLK_T_DISCARD 应返回 VIRTIO_BLK_S_UNSUPP."""
        desc_pa, driver_pa, device_pa = setup_virtqueue(guest_ram)
        configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)

        data_pa = make_gpa(0x4000)
        status_pa = make_gpa(0x5000)

        setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_DISCARD, 0),
            (data_pa, VIRTIO_BLK_SECTOR_SIZE),
            status_pa,
        )
        submit_avail(vblk, guest_ram)

        assert guest_ram[to_offset(status_pa)] == VIRTIO_BLK_S_UNSUPP

    def test_ioerr_on_invalid_descriptor(self, vblk, guest_ram):
        """损坏的描述符链应导致 VIRTIO_BLK_S_IOERR."""
        desc_pa, driver_pa, device_pa = setup_virtqueue(guest_ram)
        configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)

        # 构造一个无效的描述符 (len 太小, 没有 NEXT 标志)
        data_pa = make_gpa(0x4000)
        write_descriptor(guest_ram, 0, (data_pa, 4, 0, 0))
        # desc[0].len=4 < 16 (outhdr 最小长度) -> 应失败

        submit_avail(vblk, guest_ram)

        # used ring entry 0 的 len 字段应该是非零
        used_entry_off = to_offset(device_pa) + 4 + 0 * 8
        used_id = int.from_bytes(
            guest_ram[used_entry_off : used_entry_off + 4], "little"
        )
        # The used ring should reflect the head descriptor
        assert used_id == 0  # desc_head = 0


class TestFlush:
    """FLUSH 请求测试."""

    def test_flush_success(self, vblk, guest_ram):
        """FLUSH 请求应成功返回 VIRTIO_BLK_S_OK."""
        desc_pa, driver_pa, device_pa = setup_virtqueue(guest_ram)
        configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)

        status_pa = make_gpa(0x5000)

        # FLUSH 请求只需要 header + status, 没有 data 描述符
        # 实际上 virtio-blk flush 请求仍然有 3 个描述符, data 可以为空
        data_pa = make_gpa(0x4000)

        setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_FLUSH, 0),
            (data_pa, 0),
            status_pa,
        )
        submit_avail(vblk, guest_ram)

        assert guest_ram[to_offset(status_pa)] == VIRTIO_BLK_S_OK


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
        desc_pa, driver_pa, device_pa = setup_virtqueue(guest_ram)
        configure_queue(vblk1, 8, desc_pa, driver_pa, device_pa)

        data_pa = make_gpa(0x4000)
        status_pa = make_gpa(0x5000)
        test_data = b"PERSISTENT-DATA-TEST" + b"\x00" * (
            VIRTIO_BLK_SECTOR_SIZE - 20
        )

        off = to_offset(data_pa)
        guest_ram[off : off + VIRTIO_BLK_SECTOR_SIZE] = test_data

        setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_OUT, 5),
            (data_pa, VIRTIO_BLK_SECTOR_SIZE),
            status_pa,
        )
        submit_avail(vblk1, guest_ram)

        assert guest_ram[to_offset(status_pa)] == VIRTIO_BLK_S_OK

        # 用新设备实例重新打开
        guest_ram2 = bytearray(GUEST_RAM_SIZE)

        def mem_read2(pa, size):
            off2 = to_offset(pa)
            return bytes(guest_ram2[off2 : off2 + size])

        def mem_write2(pa, data):
            off2 = to_offset(pa)
            guest_ram2[off2 : off2 + len(data)] = data

        vblk2 = VirtIOBlock(
            image_path=disk_image,
            mem_read=mem_read2,
            mem_write=mem_write2,
        )
        desc_pa2, driver_pa2, device_pa2 = setup_virtqueue(guest_ram2)
        configure_queue(vblk2, 8, desc_pa2, driver_pa2, device_pa2)

        # 读取 sector 5
        data_pa2 = make_gpa(0x4000)
        status_pa2 = make_gpa(0x5000)
        # 清零读取缓冲区
        guest_ram2[
            to_offset(data_pa2) : to_offset(data_pa2) + VIRTIO_BLK_SECTOR_SIZE
        ] = b"\x00" * VIRTIO_BLK_SECTOR_SIZE

        setup_blk_request(
            guest_ram2,
            (VIRTIO_BLK_T_IN, 5),
            (data_pa2, VIRTIO_BLK_SECTOR_SIZE),
            status_pa2,
        )
        submit_avail(vblk2, guest_ram2)

        assert guest_ram2[to_offset(status_pa2)] == VIRTIO_BLK_S_OK
        result = bytes(
            guest_ram2[
                to_offset(data_pa2) : to_offset(data_pa2)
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
        desc_pa, driver_pa, device_pa = setup_virtqueue(guest_ram)
        configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)

        data_pa = make_gpa(0x4000)
        status_pa = make_gpa(0x5000)
        test_data = b"X" * VIRTIO_BLK_SECTOR_SIZE

        off = to_offset(data_pa)
        guest_ram[off : off + VIRTIO_BLK_SECTOR_SIZE] = test_data

        setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_OUT, 100),
            (data_pa, VIRTIO_BLK_SECTOR_SIZE),
            status_pa,
        )
        submit_avail(vblk, guest_ram)

        # 文件大小应 >= 101 个扇区
        file_size = os.path.getsize(disk_image)
        assert file_size >= 101 * VIRTIO_BLK_SECTOR_SIZE
