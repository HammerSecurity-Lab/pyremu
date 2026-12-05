#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""
预加载注入器 — 将外部提供的载荷写入调用方指定的物理地址.

载荷来源:
- RISC-V 指令流, 类似 objcopy -O binary 产物
- 或手动定义的字节序列

注入位置由调用方指定. 本模块校验区间是否落在 RAM 或引导只读存储器内,
并与已装入的映像、设备树与 initramfs 的区间比较; 任何一项不成立即拒绝注入.
注入后 Emulator 将从载荷的入口开始执行, 载荷负责设置环境并跳转到目标程序入口.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from pyremu.basic_types import AddrRange
from pyremu.preload.binaries import ImageKind, list_images, register_image

if TYPE_CHECKING:
    from pyremu.emulator import Emulator


@dataclass(frozen=True)
class PreloadSpec:
    """一次预加载请求: 文件路径、加载地址与占用尺寸."""

    path: str
    addr: int
    size: int | None = None


class Preloader:
    """将外部载荷注入物理内存并返回入口地址.

    Usage:
        p = Preloader(emu)
        entry = p.inject(code_bytes, 0x87fe_0000)          # 从 bytes
        entry = p.inject_file("/path/crt0.bin", 0x87fe_0000)
        emu.harts[0].pc = entry
    """

    def __init__(
        self,
        emu: Emulator,
    ) -> None:
        self._emu = emu

    def inject(
        self,
        code: bytes,
        addr: int,
        size: int | None = None,
        source: str = "",
    ) -> int:
        """将载荷字节写入调用方指定的物理地址.

        Args:
            code: 原始 RISC-V 机器码字节.
            addr: 写入地址; 落在引导只读存储器的范围内时写入该设备.
            size: 载荷将占用的字节数; None 时取 code 的字节数. 校验与登记
                均按该尺寸进行, 便于为载荷预留运行期使用的空间.
            source: 载荷来源, 供已加载映像登记使用; 从字节注入时为空串.

        Returns:
            载荷的起始物理地址, 即入口地址.

        Raises:
            ValueError: 占用尺寸小于载荷字节数; 区间范围不在 RAM 或引导
                只读存储器内; 或与已装入的映像、设备树、initramfs 的区间
                范围重叠.
        """
        emu = self._emu
        occupied = len(code) if size is None else size
        if occupied < len(code):
            raise ValueError(
                f"载荷的占用尺寸 {occupied} 小于字节数 {len(code)}"
            )

        bus = emu.bus
        start, end = addr, addr + occupied
        if not (
            bus.is_ram_range(start, occupied)
            or bus.is_rom_range(start, occupied)
        ):
            raise ValueError(
                f"载荷的区间范围 [0x{start:x}, 0x{end:x}) 不在 RAM 的范围"
                f"[0x{bus.ram_base:x}, 0x{bus.ram_base + bus.ram_size:x}) 或"
                f"引导只读存储器内"
            )
        code_range = AddrRange(start, occupied)
        for image in list_images(emu):
            if code_range.overlaps(AddrRange(image.start, image.size)):
                raise ValueError(
                    f"载荷的区间范围 [0x{start:x}, 0x{end:x}) 与已装入的"
                    f" {image.kind.label} 的区间范围"
                    f" [0x{image.start:x}, 0x{image.end:x}) 重叠"
                )
        if emu.boot_state.dtb_addr is not None and code_range.overlaps(
            AddrRange(emu.boot_state.dtb_addr, emu.boot_state.dtb_size)
        ):
            raise ValueError(
                f"载荷的区间范围 [0x{start:x}, 0x{end:x}) 与设备树的区间范围"
                f" [0x{emu.boot_state.dtb_addr:x}, "
                f"0x{emu.boot_state.dtb_addr + emu.boot_state.dtb_size:x}) 重叠"
            )
        if emu.boot_state.initrd is not None and code_range.overlaps(
            AddrRange(emu.boot_state.initrd.start, emu.boot_state.initrd.size)
        ):
            raise ValueError(
                f"载荷的区间范围 [0x{start:x}, 0x{end:x}) 与"
                f" initramfs 的区间范围"
                f" [0x{emu.boot_state.initrd.start:x}, "
                f"0x{emu.boot_state.initrd.end:x}) 重叠"
            )

        emu.load_code(addr, code)
        register_image(emu, ImageKind.PRELOAD, source, addr, occupied)
        return addr

    def inject_file(
        self,
        path: str,
        addr: int,
        size: int | None = None,
    ) -> int:
        """从文件读取载荷并注入调用方指定的物理地址.

        Args:
            path: 载荷文件路径 (裸二进制).
            addr: 写入地址.
            size: 载荷将占用的字节数; None 时取文件的字节数.

        Returns:
            载荷的入口地址.
        """
        p = Path(path)
        if not p.is_file():
            raise FileNotFoundError(f"preload payload file not found: {p}")
        code = p.read_bytes()
        return self.inject(code, addr, size=size, source=str(p))
