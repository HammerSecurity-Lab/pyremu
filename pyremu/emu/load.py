#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""LoadOps — 固件、设备树与内存设备的装载.

装载目标为物理地址; 落在引导只读存储器内的内容经 BootRom.load 写入, 其余
写入主存 bytearray 并预热 L2 缓存.
"""

from pathlib import Path

from pyremu import configs_gen
from pyremu.basic_types import AddrRange
from pyremu.configs_aux import cfg_int
from pyremu.preload.binaries import (
    firmware_span,
    get_image,
    ImageKind,
    register_image,
)
from pyremu.utils import dev_tree
from pyremu.utils.parse_bin import FirmwareImage

# 不超过该字节数的内容在直写主存之外再经总线写一次, 使 Python 执行路径命中
# L2 缓存; 更大的内容只直写主存. 大段逐缓存行经总线写入会膨胀到数十秒.
_FAST_LOAD_THRESHOLD = cfg_int("FAST_LOAD_THRESHOLD")


class LoadOps:
    """固件、设备树与初始化内存盘的装载步骤."""

    def build_default_dtb(self) -> bytes:
        """基于当前平台配置, 构建 DTB blob.

        固件可将此 blob 加载到物理内存并通过 a1 寄存器接收其地址.
        """
        devices = dev_tree.DefaultDtbDev(
            uart=self.peripherals.get("uart"),
            spi=self.peripherals.get("spi"),
            i2c_gen=self.peripherals.get("i2c"),
            gpio=self.peripherals.get("gpio"),
            virtio_blk=self.peripherals.get("virtio_blk"),
            virtio_net_s=self.peripherals.get("virtio_net_s"),
            watchdog=self.peripherals.get("watchdog"),
            crng=self.peripherals.get("crng"),
            power_ctrl=self.peripherals.get("power_ctrl"),
            plic=self.interrupts.plic,
            imsic=self.interrupts.imsic,
            aplic_s=self.interrupts.aplic,
        )
        return dev_tree.build_default_dtb(
            self._cfg,
            devices=devices,
            bootargs=self._boot.bootargs,
            initrd=self._boot.initrd,
            reserved_ranges=self._cfg.reserved_memory_ranges,
        )

    def load_default_dtb(
        self,
        addr: int,
    ) -> None:
        """生成 DTB, 写入物理内存, 并将地址写入所有 hart 的 a1 (x11).

        遵循 RISC-V 引导约定: 固件入口时 a1 指向设备树 blob.
        """
        self.load_dtb_blob(addr, self.build_default_dtb())

    def load_dtb_file(
        self,
        path: str,
        addr: int | None = None,
    ) -> None:
        """加载预编译的 DTB 文件到物理内存, 并将地址写入所有 hart 的 a1.

        addr 为 None 时取 ram_base + ram_size - RAM_DTB_OFFSET, 见 mk/memory.mk.
        """
        if addr is None:
            addr = (
                self._cfg.ram_base
                + self._cfg.ram_size
                - configs_gen.RAM_DTB_OFFSET
            )
        dtb = Path(path).read_bytes()
        self.load_dtb_blob(addr, dtb)
        register_image(self, ImageKind.FDT, path, addr, len(dtb))

    def load_dtb_blob(
        self,
        addr: int,
        dtb: bytes,
    ) -> None:
        """将 dtb 写入物理内存的 addr, 并设所有 hart 的 a1.

        Raises:
            ValueError: 设备树的区间范围不在 RAM 或引导只读存储器的范围之内,
                或与已装载的 initramfs 的区间范围重叠.
        """
        bus = self.bus
        start, end = addr, addr + len(dtb)
        if not (
            bus.is_ram_range(start, len(dtb))
            or bus.is_rom_range(start, len(dtb))
        ):
            raise ValueError(
                f"设备树的区间范围 [0x{start:x}, 0x{end:x}) 不在 RAM的范围"
                f" [0x{bus.ram_base:x}, 0x{bus.ram_base + bus.ram_size:x}) 或"
                f"引导只读存储器内"
            )
        if self._boot.initrd is not None and AddrRange(addr, len(dtb)).overlaps(
            AddrRange(self._boot.initrd.start, self._boot.initrd.size)
        ):
            raise ValueError(
                f"设备树的区间范围 [0x{start:x}, 0x{end:x}) 与"
                " initramfs 的区间范围"
                f" [0x{self._boot.initrd.start:x}, "
                f"0x{self._boot.initrd.end:x}) 重叠"
            )
        self._boot.dtb_addr = addr
        self._boot.dtb_size = len(dtb)
        self._boot.dtb_blob = dtb
        self.load_code(addr, dtb)
        for hart in self.harts:
            hart.write_gpr(11, addr)

    def load_initrd(
        self,
        path: str,
        addr: int,
    ) -> dev_tree.Initrd:
        """将 initramfs (cpio[.gz]) 加载到 RAM 的 addr, 记录物理范围.

        返回 Initrd(start, end); 随后 build_default_dtb 会把该范围写入
        /chosen/linux,initrd-start 与 /chosen/linux,initrd-end, 供内核解包为
        rootfs. 必须在生成 DTB 之前调用, 使该范围进入设备树.

        Raises:
            ValueError: initramfs 的区间范围不在 RAM内.
        """
        data = Path(path).read_bytes()
        bus = self.bus
        if not bus.is_ram_range(addr, len(data)):
            ram_end = bus.ram_base + bus.ram_size
            raise ValueError(
                f"initramfs 的区间范围"
                f" [0x{addr:x}, 0x{addr + len(data):x}) 不在"
                f" RAM的范围 [0x{bus.ram_base:x}, 0x{ram_end:x}) 内"
            )
        self.load_code(addr, data)
        self._boot.initrd = dev_tree.Initrd(start=addr, end=addr + len(data))
        register_image(self, ImageKind.INITRD, path, addr, len(data))
        return self._boot.initrd

    def load_code(
        self,
        addr: int,
        code: bytes,
    ) -> None:
        """将机器码写入物理 RAM 或引导只读存储器的指定地址.

        裸金属程序应加载到复位向量对应的地址. 地址落在引导只读存储器内时
        经 BootRom.load 写入, 不经总线写路径, 也不预热 L2 缓存.

        其余地址直接写入主存 bytearray, 即加速执行引擎读取指令与数据的数据源;
        不超过 _FAST_LOAD_THRESHOLD 的内容另外经总线写一次, 使 Python 执行路径
        命中 L2 缓存. 大段内容逐缓存行经总线写入会膨胀到数十秒, 故只直写主存.
        """
        rom = self.bus.boot_rom
        if rom is not None and rom.contains(addr):
            rom.load(addr - rom.base_addr, code)
            return
        self.bus.write_ram_direct(addr, code)
        if len(code) <= _FAST_LOAD_THRESHOLD:
            self.bus.write(addr, code)

    def _write_segment(self, seg, vaddr_offset: int) -> None:
        """将段数据写入物理地址 vaddr + vaddr_offset, 并按 memsz 填零.

        目标落在引导只读存储器内时经 BootRom.load 写入; 其余目标写入主存
        bytearray, 即加速执行引擎读取指令与数据的数据源. 不超过
        _FAST_LOAD_THRESHOLD 的写入同时写进 L2 缓存, 供 Python 执行路径读取.
        """
        vaddr = seg.vaddr + vaddr_offset
        rom = self.bus.boot_rom
        if rom is not None and rom.contains(vaddr):
            rom.load(vaddr - rom.base_addr, seg.data)
            if seg.memsz > len(seg.data):
                pad = vaddr + len(seg.data)
                pad_len = seg.memsz - len(seg.data)
                rom.load(pad - rom.base_addr, b"\x00" * pad_len)
            return

        # 加速执行引擎直接读取这份 bytearray
        self.bus.write_ram_direct(vaddr, seg.data)
        # 不超过阈值的段另外写一次总线, 使 Python 执行路径命中 L2 缓存
        if len(seg.data) <= _FAST_LOAD_THRESHOLD:
            self.bus.write(vaddr, seg.data)

        if seg.memsz > len(seg.data):
            zero_pad = seg.memsz - len(seg.data)
            zp_addr = vaddr + len(seg.data)
            self.bus.write_ram_direct(zp_addr, b"\x00" * zero_pad)
            if zero_pad <= _FAST_LOAD_THRESHOLD:
                self.bus.write(zp_addr, b"\x00" * zero_pad)

    def set_boot_addrs(self) -> None:
        """把各 hart 当前的 PC 写入启动地址寄存器; 未注册该设备时为空操作.

        引导只读存储器内的代码经该寄存器取得下一级程序的入口地址, 故落定各 hart
        的 PC 之后调用.
        """
        reg = self.peripherals.get("boot_addr")
        if reg is None:
            return
        for hart in self.harts:
            reg.set_entry(hart.id, hart.pc)

    def load_firmware(
        self,
        image: FirmwareImage | None,
        load_offset: int = 0,
        source: str | None = None,
    ) -> None:
        """加载由 parse_firmware() 解析得到的固件镜像.

        将镜像的所有内存段写入物理内存, 并把所有 hart 的 PC 设置为镜像的入口
        地址加 load_offset.

        load_offset 用于 PIE 固件搬迁: ELF 段链接在地址 0 而 RAM 从
        ram_base 开始时, 传入 load_offset=ram_base 即可把各段上移.

        source 提供登记表中的来源路径; 未给出时沿用已登记路径, 无已登记项时
        为空串. 本函数始终把固件登记到已加载映像表.
        """
        if image is None:
            raise ValueError("载入了无效的镜像")

        for seg in image.segments:
            self._write_segment(seg, load_offset)

        # load_offset 非 0 时施加 PIE 装载偏移: 固件链接在低地址而主存位于
        # 高地址, S 模式经 mret 进入时使用链接地址, 该地址也须访问到同一批字节.
        if load_offset != 0 and image.segments:
            for seg in image.segments:
                self._write_segment(seg, 0)
            link_min = min(seg.vaddr for seg in image.segments)
            link_max = max(seg.vaddr + seg.memsz for seg in image.segments)
            self.bus.apply_pie_ofs(link_min, link_max - link_min)

        # 将所有 hart 的 PC 设置为入口地址
        for hart in self.harts:
            hart.pc = image.entry_point + load_offset
        self.set_boot_addrs()

        # 装入的段覆盖了既有的内存内容, 两个 TLB 中既有的翻译一律作废: 页表本身
        # 可能就在被覆盖的范围内.
        for hart in self.harts:
            hart.itlb.flush_all()
            hart.dtlb.flush_all()
        self.bus.note_tlb_flush()

        if source is not None:
            firmware_path = source
        else:
            existing = get_image(self, ImageKind.FIRMWARE)
            firmware_path = "" if existing is None else existing.path
        start, end = firmware_span(image, load_offset)
        register_image(
            self, ImageKind.FIRMWARE, firmware_path, start, end - start
        )
