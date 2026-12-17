#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""固件装载与 satp 写入通知."""

import pytest

from pyremu.emulator import Emulator
from pyremu.preload.binaries import ImageKind
from pyremu.utils.parse_bin import FirmwareImage, FirmwareSegment

RAM_BASE = 0x8000_0000
RAM_SIZE = 0x0100_0000
KERNEL = b"\x13\x00\x00\x00" * 4


class TestLoadFirmware:
    """load_firmware 边界用例."""

    def test_none_image_raises_valueerror(self):
        """image=None 时抛出 ValueError."""
        emu = Emulator()
        with pytest.raises(ValueError, match="无效"):
            emu.load_firmware(None)

    def test_segment_outside_ram_raises_valueerror(self):
        """固件段越出 RAM 时拒绝装载, 不静默丢弃."""
        emu = Emulator(harts_num=1, ram_base=0x80000000, ram_size=0x1000)
        seg = FirmwareSegment(
            vaddr=0x80002000, data=b"\x13\x00\x00\x00", memsz=4
        )
        image = FirmwareImage(
            entry_point=0x80002000, segments=[seg], format="raw"
        )
        with pytest.raises(ValueError, match="不在 RAM"):
            emu.load_firmware(image)

    def test_load_code_rejects_unmapped_address(self):
        """load_code 直接调用时也不得静默丢弃越界载荷."""
        emu = Emulator(harts_num=1, ram_base=0x80000000, ram_size=0x1000)
        with pytest.raises(ValueError, match="装载区间"):
            emu.load_code(0x70000000, b"\x13\x00\x00\x00")

    def test_load_code_rejects_device_address(self):
        """load_code 写入 MMIO 设备区间时自动拒绝."""
        emu = Emulator(harts_num=1, ram_base=0x80000000, ram_size=0x1000)
        uart_base = emu.config.periph.uart_base
        assert uart_base and emu.bus.is_device_addr(uart_base)
        with pytest.raises(ValueError, match="装载区间"):
            emu.load_code(uart_base, b"\x00")

    def test_segment_inside_boot_rom_is_loaded(self):
        """落在引导只读存储器内的固件段写入该设备, 不落到主存."""
        emu = Emulator(harts_num=1, ram_base=0x80000000, ram_size=0x1000)
        rom = emu.bus.boot_rom
        assert rom is not None
        addr = rom.base_addr + 0x40
        seg = FirmwareSegment(vaddr=addr, data=b"\x13\x00\x00\x00", memsz=8)
        image = FirmwareImage(entry_point=addr, segments=[seg], format="raw")
        emu.load_firmware(image)
        assert bytes(rom.data[0x40:0x48]) == b"\x13\x00\x00\x00\x00\x00\x00\x00"
        assert emu.harts[0].pc == addr

    def test_segment_crossing_boot_rom_end_raises_valueerror(self):
        """固件段的末尾越过引导只读存储器上界时拒绝装载."""
        emu = Emulator(harts_num=1, ram_base=0x80000000, ram_size=0x1000)
        rom = emu.bus.boot_rom
        assert rom is not None
        addr = rom.base_addr + rom.size - 1
        seg = FirmwareSegment(vaddr=addr, data=b"\x13\x00\x00\x00", memsz=4)
        image = FirmwareImage(entry_point=addr, segments=[seg], format="raw")
        with pytest.raises(ValueError, match="RAM 或引导只读"):
            emu.load_firmware(image)

    def test_dtb_file_rejects_invalid_magic(self, tmp_path):
        """预编译设备树缺少 DTB 魔数时拒绝装载."""
        emu = Emulator(harts_num=1)
        path = tmp_path / "bad.dtb"
        path.write_bytes(b"not-a-dtb")
        with pytest.raises(ValueError, match="格式非法"):
            emu.load_dtb_file(str(path), emu.config.ram_base)

    def test_initrd_empty_file_rejected(self, tmp_path):
        """空的 initramfs 不会被当作有效载荷."""
        emu = Emulator(harts_num=1)
        path = tmp_path / "empty.cpio"
        path.write_bytes(b"")
        with pytest.raises(ValueError, match="为空"):
            emu.load_initrd(str(path), emu.config.ram_base)


class TestPlacementAgainstReservedMemory:
    """内核、initramfs 与设备树遵守保留内存与已装入映像的区间."""

    def _emu(self, reserved: list[tuple[int, int]] | None = None):
        emu = Emulator(harts_num=1, ram_base=RAM_BASE, ram_size=RAM_SIZE)
        emu.config.reserved_memory_ranges = reserved or []
        return emu

    def test_kernel_inside_reserved_memory_rejected(self):
        """内核落在保留内存内时拒绝装载."""
        reserved = [(RAM_BASE + 0x1000, 0x1000)]
        emu = self._emu(reserved)
        with pytest.raises(ValueError, match="保留内存"):
            emu.load_kernel(KERNEL, RAM_BASE + 0x1000)

    def test_kernel_adjacent_to_reserved_memory_accepted(self):
        """内核紧接保留内存末尾时允许装载."""
        reserved = [(RAM_BASE + 0x1000, 0x1000)]
        emu = self._emu(reserved)
        addr = RAM_BASE + 0x2000
        emu.load_kernel(KERNEL, addr)
        images = emu.list_images_of_kind(ImageKind.KERNEL)
        assert [(image.start, image.size) for image in images] == [
            (addr, len(KERNEL))
        ]

    def test_initrd_overlapping_kernel_rejected(self, tmp_path):
        """initramfs 与内核区间重叠时拒绝装载."""
        emu = self._emu()
        addr = RAM_BASE + 0x1000
        emu.load_kernel(KERNEL, addr)
        img = tmp_path / "initrd.cpio"
        img.write_bytes(b"payload")
        with pytest.raises(ValueError, match="已装入的"):
            emu.load_initrd(str(img), addr)

    def test_initrd_inside_reserved_memory_rejected(self, tmp_path):
        """initramfs 落在保留内存内时拒绝装载."""
        reserved = [(RAM_BASE + 0x1000, 0x1000)]
        emu = self._emu(reserved)
        img = tmp_path / "initrd.cpio"
        img.write_bytes(b"payload")
        with pytest.raises(ValueError, match="保留内存"):
            emu.load_initrd(str(img), RAM_BASE + 0x1000)

    def test_dtb_overlapping_kernel_rejected(self):
        """设备树与内核区间重叠时拒绝装载."""
        emu = self._emu()
        addr = RAM_BASE + 0x1000
        emu.load_kernel(KERNEL, addr)
        with pytest.raises(ValueError, match="已装入的"):
            emu.load_dtb_blob(addr, b"DTBSTUB0")

    def test_dtb_inside_reserved_memory_rejected(self):
        """设备树落在保留内存内时拒绝装载."""
        reserved = [(RAM_BASE + 0x1000, 0x1000)]
        emu = self._emu(reserved)
        with pytest.raises(ValueError, match="保留内存"):
            emu.load_dtb_blob(RAM_BASE + 0x1000, b"DTBSTUB0")


class TestSatpFlushNotification:
    """Python 侧写 satp 时通知加速执行引擎作废既有翻译条目."""

    def test_satp_write_bumps_tlb_flush_counter(self):
        emu = Emulator(harts_num=1)
        hart = emu.harts[0]
        before = emu.bus.tlb_flush_cnt.value
        hart.satp_val = (8 << 60) | 0x1000
        assert emu.bus.tlb_flush_cnt.value == before + 1
