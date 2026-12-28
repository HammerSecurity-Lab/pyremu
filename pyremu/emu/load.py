#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""LoadOps: 固件、设备树与内存设备的装载.

装载目标为物理地址; 落在引导只读存储器内的内容经 BootRom.load 写入, 其余
写入主存 bytearray 并预热 L2 缓存.
"""

from pathlib import Path

from pyremu import configs_gen
from pyremu.configs_aux import cfg_int
from pyremu.platform import DeviceKind
from pyremu.preload.binaries import (
    firmware_span,
    ImageKey,
    ImageKind,
    LoadedImage,
)
from pyremu.preload.placement import Placement
from pyremu.utils import dev_tree
from pyremu.utils.parse_bin import FirmwareImage

# 不超过该字节数的内容在直写主存之外再经总线写一次, 使 Python 执行路径命中
# L2 缓存; 更大的内容只直写主存. 大段逐缓存行经总线写入会膨胀到数十秒.
_FAST_LOAD_THRESHOLD = cfg_int("FAST_LOAD_THRESHOLD")


UartPorts = tuple[dev_tree.UartPort, ...]


class LoadOps:
    """固件、设备树、初始化内存盘与已加载映像登记的步骤."""

    _images: dict[ImageKey, LoadedImage]

    def register_image(
        self,
        kind: ImageKind,
        path: str,
        start: int,
        size: int,
    ) -> None:
        """登记一个已装入的映像.

        以类别与物理起始地址作为键; 同一位置再次登记时覆盖旧条目, 同一类别的
        不同位置可以共存, 因而支持多个预加载载荷.
        """
        self._images[(kind, start)] = LoadedImage(kind, path, start, size)

    def get_image(self, kind: ImageKind) -> LoadedImage | None:
        """取指定类别中物理起始地址最低的映像; 未登记时返回 None."""
        images = self.list_images_of_kind(kind)
        return images[0] if images else None

    def list_images_of_kind(self, kind: ImageKind) -> list[LoadedImage]:
        """按物理起始地址列出指定类别的全部映像."""
        images = [
            image
            for (image_kind, _), image in self._images.items()
            if image_kind is kind
        ]
        return sorted(images, key=lambda image: image.start)

    def list_images(self) -> list[LoadedImage]:
        """按物理起始地址列出全部已装入映像."""
        return sorted(
            self._images.values(),
            key=lambda image: (image.start, image.end),
        )

    def clear_images(self) -> None:
        """清除已装入映像的登记表."""
        self._images.clear()

    def build_default_dtb(self) -> bytes:
        """基于当前平台配置, 构建 DTB blob.

        固件可将此 blob 加载到物理内存并通过 a1 寄存器接收其地址.
        """
        devices = dev_tree.DefaultDtbDev(
            uarts=self._dtb_uarts(),
            spi=self.peripherals.get("spi"),
            i2c_gen=self.peripherals.get("i2c"),
            gpio=self.peripherals.get("gpio"),
            virtio_blks=tuple(
                (dev.base_addr, dev.irq)
                for _name, dev in self.peripherals.virtio_blks
            ),
            virtio_nets=tuple(
                (slot, self.peripherals[slot.name])
                for slot in self._cfg.periph.slots
                if (
                    slot.kind is DeviceKind.VIRTIO_NET
                    and slot.name in self.peripherals
                )
            ),
            watchdog=self.peripherals.get("watchdog"),
            crng=self.peripherals.get("crng"),
            power_ctrl=self.peripherals.get("power_ctrl"),
            plic=self.interrupts.plic,
            imsic=self.interrupts.imsic,
            aplic_s=self.interrupts.aplic,
            model_devices=tuple(
                slot
                for slot in self._cfg.periph.slots
                if (
                    slot.kind is DeviceKind.MODEL_DEVICE
                    and slot.name in self.peripherals
                )
            ),
        )
        return dev_tree.build_default_dtb(
            self._cfg,
            devices=devices,
            bootargs=self._boot.bootargs,
            initrd=self._boot.initrd,
            reserved_ranges=self._cfg.reserved_memory_ranges,
        )

    def _dtb_uarts(self) -> UartPorts:
        """设备树中的串口节点: 控制台串口在前, 其余串口与串行外设在后."""
        uarts: list[dev_tree.UartPort] = []
        for name, uart in self.peripherals.uarts:
            uarts.append(
                dev_tree.UartPort(
                    base=uart.base_addr,
                    irq=uart.irq,
                    is_console=name == "uart",
                )
            )
        for slot in self._cfg.periph.slots:
            if (
                slot.kind is not DeviceKind.SERIAL_PORT
                or slot.name not in self.peripherals
            ):
                continue
            uarts.append(
                dev_tree.UartPort(
                    base=slot.base,
                    irq=slot.irq,
                    is_exposed=slot.is_guest_visible,
                )
            )
        return tuple(uarts)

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

        addr 为 None 时取 ram_base + ram_size - RAM_DTB_OFFSET,
        见 mk/memory-defs.mk.
        """
        if addr is None:
            addr = (
                self._cfg.ram_base
                + self._cfg.ram_size
                - configs_gen.RAM_DTB_OFFSET
            )
        dtb = Path(path).read_bytes()
        if len(dtb) < 4 or dtb[:4] != b"\xd0\x0d\xfe\xed":
            raise ValueError(f"设备树文件格式非法: {path}")
        self.load_dtb_blob(addr, dtb)
        self.register_image(ImageKind.FDT, path, addr, len(dtb))

    def load_dtb_blob(
        self,
        addr: int,
        dtb: bytes,
    ) -> None:
        """将 dtb 写入物理内存的 addr, 并设所有 hart 的 a1.

        Raises:
            ValueError: 设备树的区间范围不在 RAM 或引导只读存储器的范围之内,
                或与保留内存、已装载的映像或 initramfs 的区间范围重叠.
        """
        Placement(
            addr,
            len(dtb),
            "设备树",
            ignored_kinds=(ImageKind.FIRMWARE,),
        ).check(self)
        self._boot.dtb_addr = addr
        self._boot.dtb_size = len(dtb)
        self._boot.dtb_blob = dtb
        self.load_code(addr, dtb)
        for hart in self.harts:
            hart.write_gpr(11, addr)

    def load_kernel(
        self,
        data: bytes,
        addr: int,
        source: str = "",
    ) -> None:
        """预载内核 Image 到存储区间, 并登记到已加载映像列表.

        Raises:
            ValueError: 内核为空, 区间越出存储区间, 或与保留内存、已装载的
                映像、设备树或 initramfs 的区间范围重叠.
        """
        if not data:
            raise ValueError("内核文件为空")
        Placement(addr, len(data), "内核").check(self)
        self.load_code(addr, data)
        self.register_image(ImageKind.KERNEL, source, addr, len(data))

    def load_initrd(
        self,
        path: str,
        addr: int,
    ) -> dev_tree.Initrd:
        """将 initramfs (cpio[.gz]) 加载到存储区间的 addr, 记录物理范围.

        返回 Initrd(start, end); 随后 build_default_dtb 会把该范围写入
        /chosen/linux,initrd-start 与 /chosen/linux,initrd-end, 供内核解包为
        rootfs. 必须在生成 DTB 之前调用, 使该范围进入设备树.

        Raises:
            ValueError: initramfs 为空, 区间越出存储区间, 或与保留内存、
                已装载的映像、设备树或 initramfs 的区间范围重叠.
        """
        data = Path(path).read_bytes()
        if not data:
            raise ValueError(f"initramfs 文件为空: {path}")
        Placement(
            addr,
            len(data),
            "initramfs",
        ).check(self)
        self.load_code(addr, data)
        self._boot.initrd = dev_tree.Initrd(start=addr, end=addr + len(data))
        self.register_image(ImageKind.INITRD, path, addr, len(data))
        return self._boot.initrd

    def load_code(
        self,
        addr: int,
        code: bytes,
    ) -> None:
        """将机器码写入物理 RAM 或引导只读存储器的指定地址.

        裸金属程序应加载到复位向量对应的地址. 地址落在引导只读存储器内时
        经 BootRom.load 写入, 不经总线写路径, 也不预热 L2 缓存; 越出存储
        区间时由总线抛出 ValueError.

        其余地址直接写入主存 bytearray, 即加速执行引擎读取指令与数据的数据源;
        不超过 _FAST_LOAD_THRESHOLD 的内容另外经总线写一次, 使 Python 执行路径
        命中 L2 缓存. 大段内容逐缓存行经总线写入会膨胀到数十秒, 故只直写主存.
        """
        bus = self.bus
        bus.load(addr, code)
        rom = bus.boot_rom
        if (rom is None or not rom.contains(addr)) and (
            len(code) <= _FAST_LOAD_THRESHOLD
        ):
            bus.write(addr, code)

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

        bus = self.bus
        for seg in image.segments:
            vaddr = seg.vaddr + load_offset
            size = max(len(seg.data), seg.memsz)
            if not bus.is_accessible(vaddr, size):
                raise ValueError(
                    f"固件段 {seg.name} 的区间范围 "
                    f"[0x{vaddr:x}, 0x{vaddr + size:x}) 不在 RAM 或引导只读"
                    "存储器内"
                )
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
            existing = self.get_image(ImageKind.FIRMWARE)
            firmware_path = "" if existing is None else existing.path
        start, end = firmware_span(image, load_offset)
        self.register_image(
            ImageKind.FIRMWARE, firmware_path, start, end - start
        )
