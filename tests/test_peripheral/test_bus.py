#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""共享总线 (Bus) 测试: RAM 读写, 设备路由, MMIO 检测."""

import pytest

from pyremu.emulator import Emulator
from pyremu.memory.bus import Bus, Device
from pyremu.peripheral.gpio import GPIO
from pyremu.peripheral.i2c import I2C
from pyremu.peripheral.spi import SPI
from pyremu.peripheral.uart import UART
from pyremu.platform import PeripheralConfig, PlatformConfig


class _DummyDevice(Device):
    """一个简单的测试设备: 读写时记录副作用."""

    def __init__(self, base: int, sz: int):
        self.base_addr = base
        self.size = sz
        self.last_read_offset = -1
        self.last_write_offset = -1
        self.last_write_data = b""
        self._reg = 0

    def read(self, offset: int, size: int) -> bytes:
        self.last_read_offset = offset
        return self._reg.to_bytes(size, "little")

    def write(self, offset: int, data: bytes) -> None:
        self.last_write_offset = offset
        self.last_write_data = data
        self._reg = int.from_bytes(data, "little")


class TestBusRAM:
    """直接 RAM 读写.

    使用 ram_base=0 以简化地址计算, 脱离平台约束.
    默认 ram_base (0x8000_0000) 的测试由 test_emulator 间接覆盖.
    """

    @pytest.fixture
    def bus(self) -> Bus:
        return Bus(ram_size=1024 * 1024, ram_base=0)  # 1 MiB, 基址为 0 简化测试

    def test_read_write_ram(self, bus):
        """基本读写."""
        bus.write(0x1000, b"\xde\xad\xbe\xef")
        data = bus.read(0x1000, 4)
        assert data == b"\xde\xad\xbe\xef"

    def test_read_partial(self, bus):
        """部分字节读取."""
        bus.write(0x2000, b"\x01\x02\x03\x04\x05\x06\x07\x08")
        assert bus.read(0x2000, 1) == b"\x01"
        assert bus.read(0x2002, 2) == b"\x03\x04"
        assert bus.read(0x2004, 4) == b"\x05\x06\x07\x08"


class TestBusDevice:
    """设备路由和 MMIO 检测."""

    @pytest.fixture
    def bus(self) -> Bus:
        b = Bus(ram_size=1024 * 1024, ram_base=0)
        dev = _DummyDevice(base=0x10000000, sz=0x1000)
        b.add_device(0x10000000, dev)
        return b

    def test_device_read_routed(self, bus):
        """设备地址的读应路由到设备."""
        data = bus.read(0x10000000, 4)
        assert data == b"\x00\x00\x00\x00"  # 设备初始值
        dev = bus.devices[0x10000000]
        assert dev.last_read_offset == 0

    def test_device_write_routed(self, bus):
        """设备地址的写应路由到设备."""
        bus.write(0x10000004, b"\x42\x00\x00\x00")
        dev = bus.devices[0x10000000]
        assert dev.last_write_offset == 4
        assert dev.last_write_data == b"\x42\x00\x00\x00"

    def test_is_device_addr(self, bus):
        """is_device_addr 正确判断地址是否属于设备区域."""
        assert bus.is_device_addr(0x10000000)
        assert bus.is_device_addr(0x100000FF)
        assert bus.is_device_addr(0x10000FFF)
        assert not bus.is_device_addr(0x00000000)
        assert not bus.is_device_addr(0x10001000)  # 超出设备范围

    def test_device_addr_bypasses_cache(self, bus):
        """设备地址读写应绕过 L2 缓存."""
        # 无 L2 缓存时也正常工作
        data = bus.read(0x10000008, 2)
        assert data is not None


class TestBusPMA:
    """PMA (Physical Memory Attributes) 和地址空间布局.

    RISC-V 特权架构未规定统一的全局物理内存映射, 但主流平台
    (SiFive / QEMU virt) 将 DRAM 置于 0x8000_0000 起始,
    低地址留给 MMIO 设备。Bus 通过 *ram_base* 参数适配不同布局。
    """

    # 模拟 SiFive Freedom Ux00 平台: 128 MiB DRAM @ 0x8000_0000
    RAM_BASE = 0x8000_0000

    @pytest.fixture
    def bus(self) -> Bus:
        return Bus(ram_size=16 * 1024 * 1024, ram_base=self.RAM_BASE)  # 16 MiB

    # -------- RAM 范围 --------

    def test_ram_read_write_in_range(self, bus):
        """RAM 范围内的读写正常工作."""
        addr = self.RAM_BASE + 0x1000
        bus.write(addr, b"\xde\xad\xc0\xde")
        assert bus.read(addr, 4) == b"\xde\xad\xc0\xde"

    def test_ram_read_write_at_base(self, bus):
        """RAM 基址 (ram_base) 本身可读写."""
        bus.write(self.RAM_BASE, b"\x01\x02\x03\x04")
        assert bus.read(self.RAM_BASE, 4) == b"\x01\x02\x03\x04"

    def test_ram_read_out_of_range_returns_zero(self, bus):
        """超出 RAM 范围的读返回全 0 (模拟未映射地址)."""
        # 低于 RAM 基址
        assert bus.read(self.RAM_BASE - 4, 4) == b"\x00\x00\x00\x00"
        # 高于 RAM 末尾
        assert bus.read(self.RAM_BASE + 0x1000_0000, 4) == b"\x00\x00\x00\x00"

    # -------- PMA 查询 --------

    def test_is_ram_addr(self, bus):
        """is_ram_addr 正确判断地址是否在 RAM 范围内."""
        assert bus.is_ram_addr(self.RAM_BASE)
        assert bus.is_ram_addr(self.RAM_BASE + 0xFFF)
        assert not bus.is_ram_addr(self.RAM_BASE - 1)  # 基址前一字节
        assert not bus.is_ram_addr(0x0)

    def test_is_valid_addr(self, bus):
        """is_valid_addr 对 RAM 和设备地址返回 True, 空洞返回 False."""
        # RAM 地址
        assert bus.is_valid_addr(self.RAM_BASE)
        # 设备地址
        dev = _DummyDevice(base=0x0200_0000, sz=0x10000)
        bus.add_device(0x0200_0000, dev)
        assert bus.is_valid_addr(0x0200_0000)
        # 空洞地址: 设备区与 RAM 区之间
        assert not bus.is_valid_addr(0x4000_0000)
        # 地址 0
        assert not bus.is_valid_addr(0x0)

    def test_is_valid_addr_device_above_ram(self, bus):
        """设备地址可高于 RAM 基址, 不影响判断."""
        dev = _DummyDevice(base=0xC000_0000, sz=0x1000)
        bus.add_device(0xC000_0000, dev)
        assert bus.is_valid_addr(0xC000_0000)

    def test_pma_check_rejects_range_crossing_ram_end(self, bus):
        """区间越过 RAM 末尾: 起始地址在 RAM 内也不放行."""
        ram_end = self.RAM_BASE + 16 * 1024 * 1024
        assert bus.pma_check(ram_end - 8, 8)
        assert not bus.pma_check(ram_end - 4, 8)
        assert not bus.pma_check(ram_end, 1)

    def test_pma_check_rejects_range_crossing_device_end(self, bus):
        """区间越过设备窗口末尾: 起始地址在窗口内也不放行."""
        dev = _DummyDevice(base=0x0200_0000, sz=0x1000)
        bus.add_device(0x0200_0000, dev)
        assert bus.pma_check(0x0200_0FFC, 4)
        assert not bus.pma_check(0x0200_0FFC, 8)
        assert not bus.pma_check(0x0200_0FF4, 16)

    # -------- 存储区间 --------

    def test_storage_intervals_include_ram(self, bus):
        """主存在构造时即登记为存储区间."""
        assert bus.storage_intervals == (
            ("主存", self.RAM_BASE, 16 * 1024 * 1024),
        )

    def test_storage_intervals_include_boot_rom(self, bus):
        """引导只读存储器注册后成为存储区间, 与主存并列."""
        bus.add_boot_rom(0x4000_0000, 0x10000)
        assert bus.storage_intervals == (
            ("主存", self.RAM_BASE, 16 * 1024 * 1024),
            ("引导只读存储器", 0x4000_0000, 0x10000),
        )

    # -------- 设备 DMA 的主存读 --------

    # -------- 设备区间列举 --------

    def test_device_entries_empty(self, bus):
        """未注册设备时返回空元组."""
        assert bus.device_entries() == ()

    def test_device_entries_sorted_by_base(self, bus):
        """按基址升序返回 (基址, 设备)."""
        low = _DummyDevice(base=0, sz=0x100)
        high = _DummyDevice(base=0, sz=0x100)
        bus.add_device(0x1000_4000, high)
        bus.add_device(0x1000_0000, low)
        assert bus.device_entries() == (
            (0x1000_0000, low),
            (0x1000_4000, high),
        )

    def test_device_entries_include_boot_rom(self, bus):
        """引导只读存储器同样属于设备表."""
        rom = bus.add_boot_rom(0x4000_0000, 0x10000)
        assert bus.device_entries() == ((0x4000_0000, rom),)

    def test_is_storage_range_accepts_boot_rom(self, bus):
        """引导只读存储器内的区间可存放映像, 越过其两端则否."""
        bus.add_boot_rom(0x4000_0000, 0x10000)
        assert bus.is_storage_range(0x4000_0000, 0x100)
        assert bus.is_storage_range(0x4000_FF00, 0x100)
        assert not bus.is_storage_range(0x4000_FFFF, 2)
        assert not bus.is_storage_range(0x3FFF_FF00, 0x100)

    # -------- 存储区间可访问性 --------

    def test_is_accessible_accepts_ram_range(self, bus):
        """主存内的区间可访问, 越过主存两端则否."""
        ram_end = self.RAM_BASE + 16 * 1024 * 1024
        assert bus.is_accessible(self.RAM_BASE, 0x100)
        assert bus.is_accessible(ram_end - 0x100, 0x100)
        assert not bus.is_accessible(ram_end - 0x100, 0x101)
        assert not bus.is_accessible(self.RAM_BASE - 1, 2)
        assert not bus.is_accessible(self.RAM_BASE, -1)

    def test_is_accessible_accepts_boot_rom_range(self, bus):
        """引导只读存储器在注册后纳入可访问区间, 越过其两端则否."""
        assert not bus.is_accessible(0x4000_0000, 0x100)
        bus.add_boot_rom(0x4000_0000, 0x10000)
        assert bus.is_accessible(0x4000_0000, 1)
        assert bus.is_accessible(0x4000_FF00, 0x100)
        assert not bus.is_accessible(0x4000_FF00, 0x101)
        assert not bus.is_accessible(0x3FFF_FFFF, 2)

    def test_is_accessible_rejects_range_spanning_adjacent_storages(self):
        """相邻的两个存储区间之间不连通, 跨边界区间必须拒绝."""
        bus = Bus(ram_size=0x1000, ram_base=0x1000)
        bus.add_boot_rom(0x2000, 0x1000)
        assert bus.is_accessible(0x1FF0, 0x10)
        assert bus.is_accessible(0x2000, 0x10)
        assert not bus.is_accessible(0x1FF0, 0x20)
        assert not bus.is_accessible(0x1000, 0x1001)

    def test_load_dispatches_to_ram_and_boot_rom(self, bus):
        """Bus.load 按目标区间分派到主存或引导只读存储器."""
        rom = bus.add_boot_rom(0x4000_0000, 0x1000)
        bus.load(0x8000_0000, b"\x11\x22")
        assert bus.read(0x8000_0000, 2) == b"\x11\x22"
        bus.load(0x4000_0100, b"\x33\x44")
        assert bytes(rom.data[0x100:0x102]) == b"\x33\x44"

    def test_load_rejects_unmapped_and_device_ranges(self, bus):
        """装载到空洞、MMIO 设备或越出存储区间时自动拒绝."""
        dev = _DummyDevice(base=0x1000_0000, sz=0x1000)
        bus.add_device(0x1000_0000, dev)
        with pytest.raises(ValueError, match="装载区间"):
            bus.load(0x2000_0000, b"\x00")
        with pytest.raises(ValueError, match="装载区间"):
            bus.load(0x1000_0000, b"\x00")
        with pytest.raises(ValueError, match="装载区间"):
            bus.load(0x8000_0000 + 16 * 1024 * 1024 - 1, b"\x00\x00")

    def test_is_storage_range_matches_is_accessible(self, bus):
        """两种区间判定对同一输入给出一致结果."""
        bus.add_boot_rom(0x4000_0000, 0x10000)
        cases = [
            (self.RAM_BASE, 8),
            (self.RAM_BASE + 16 * 1024 * 1024 - 4, 8),
            (0x4000_0000, 8),
            (0x4000_FFFC, 8),
            (0x2000_0000, 8),
        ]
        for addr, size in cases:
            assert bus.is_storage_range(addr, size) == bus.is_accessible(
                addr, size
            )

    # -------- ram_base 可配置 --------

    def test_ram_base_zero(self):
        """ram_base=0 的配置: RAM 覆盖 [0, ram_size), 兼容嵌入式布局."""
        bus = Bus(ram_size=64 * 1024, ram_base=0)
        bus.write(0, b"\xaa")
        assert bus.read(0, 1) == b"\xaa"
        bus.write(0xFFFF, b"\xbb")
        assert bus.read(0xFFFF, 1) == b"\xbb"
        # 超出范围
        assert bus.read(0x10000, 1) == b"\x00"

    def test_ram_base_mid_space(self):
        """ram_base 可在地址空间任意位置, 不受低地址设备影响."""
        bus = Bus(ram_size=4096, ram_base=0x4000_0000)
        dev = _DummyDevice(base=0x1000_0000, sz=0x1000)
        bus.add_device(0x1000_0000, dev)
        # 设备访问正常
        bus.write(0x1000_0000, b"\x42")
        assert bus.read(0x1000_0000, 1) == b"\x42"
        # RAM 访问正常
        bus.write(0x4000_0000, b"\x77")
        assert bus.read(0x4000_0000, 1) == b"\x77"
        # 空洞
        assert not bus.is_valid_addr(0x2000_0000)


class TestDeviceNarrowRead:
    """设备寄存器窄宽度读取: 1/2 字节 load 不应溢出."""

    def test_byte_read_from_high_bit_reg(self):
        """UART RXFIFO_EMPTY (bit31=1) 在 lb (size=1) 读取时仅返回低字节."""
        u = UART(base=0x1000_0000)
        # RXDATA (offset=4) 在 RX 空时返回 RXFIFO_EMPTY = 1<<31
        val4 = u.read(4, 4)  # 4 字节读: 应成功
        assert len(val4) == 4
        assert int.from_bytes(val4, "little", signed=False) == (1 << 31)

        val1 = u.read(4, 1)  # 1 字节读: bit31 被截断, 返回 0x00
        assert len(val1) == 1
        assert val1 == b"\x00"

    def test_halfword_read_from_high_bit_reg(self):
        """2 字节读应截断高位."""
        u = UART(base=0x1000_0000)
        val2 = u.read(4, 2)  # 2 字节读
        assert len(val2) == 2
        assert val2 == b"\x00\x00"  # bit31 在字节 3, 被截去

    def test_spi_byte_read_truncates(self):
        """SPI 设备也正确截断."""
        s = SPI(base=0x1000_1000)
        val1 = s.read(0, 1)  # CTRL 寄存器, 初始为 0
        assert len(val1) == 1
        assert val1 == b"\x00"

    def test_i2c_byte_read_truncates(self):
        """I2C 设备也正确截断."""
        i2c = I2C(base=0x1000_2000)
        val1 = i2c.read(0, 1)
        assert len(val1) == 1
        assert val1 == b"\x00"

    def test_gpio_byte_read_truncates(self):
        """GPIO 设备也正确截断."""
        g = GPIO(base=0x1000_3000)
        val1 = g.read(0, 1)
        assert len(val1) == 1
        assert val1 == b"\x00"


# ============================================================
#  SPI / I2C / GPIO 外设注册
# ============================================================


class TestPeripheralInit:
    """SPI / I2C / GPIO 外设在显式给出基址时注册到总线."""

    @staticmethod
    def _emu(**periph_kw: int) -> Emulator:
        return Emulator(PlatformConfig(periph=PeripheralConfig(**periph_kw)))

    def test_spi_registered_on_bus(self):
        """SPI 设备在 0x10001000."""
        emu = self._emu(spi_base=0x1000_1000)
        assert emu.peripherals.get("spi") is not None
        assert emu.bus.is_device_addr(0x10001000)

    def test_i2c_registered_on_bus(self):
        """I2C 设备在 0x10002000."""
        emu = self._emu(i2c_base=0x1000_2000)
        assert emu.peripherals.get("i2c") is not None
        assert emu.bus.is_device_addr(0x10002000)

    def test_gpio_registered_on_bus(self):
        """GPIO 设备在 0x10003000."""
        emu = self._emu(gpio_base=0x1000_3000)
        assert emu.peripherals.get("gpio") is not None
        assert emu.bus.is_device_addr(0x10003000)
