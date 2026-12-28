#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""固件、内核、initramfs 与磁盘镜像的装载."""

import argparse
from collections.abc import Iterable
from pathlib import Path
import sys

from loguru import logger

from pyremu import configs_gen
from pyremu.basic_types import AddrRange
from pyremu.debug.cli.args import LoadImageSpec
from pyremu.debug.cli.context import BootContext
from pyremu.defaults.paths import DEFAULT_DISK_IMAGE
from pyremu.emulator import Emulator
from pyremu.platform import PlatformParams
from pyremu.utils import dev_tree
from pyremu.utils.parse_bin import FirmwareImage, parse_firmware
from pyremu.utils.type_aux.string import fmt_size

LoadedFirmware = tuple[FirmwareImage, int]


class ImageLoader:
    """固件、内核、initramfs 与磁盘镜像的装载."""

    @staticmethod
    def image_in_rom(
        image: FirmwareImage,
        rom: AddrRange,
    ) -> bool:
        """判断固件的全部段是否落在引导只读存储器内.

        引导只读存储器基址取 0 表示不注册该设备, 此时任何映像都不从它启动.
        """
        if not rom.base_addr:
            return False
        if not image.segments:
            return rom.contains(image.entry_point)
        start = min(seg.vaddr for seg in image.segments)
        end = max(seg.vaddr + seg.memsz for seg in image.segments)
        return rom.contains_range(start, end - start)

    @classmethod
    def load_firmware_image(
        cls,
        fw_path: str,
        base_addr: int,
        ram_base: int,
        rom: AddrRange | None = None,
    ) -> LoadedFirmware:
        """解析固件并计算装载偏移.

        返回 (image, load_offset). 段的链接地址最小值不低于 ram_base,
        或全部段落在引导只读存储器内时偏移为 0; 其余 ELF 固件按链接地址
        加 ram_base 装入.
        rom 未给出时取 configs_gen 中的引导只读存储器区间.
        """
        if rom is None:
            rom = AddrRange(configs_gen.ROM_BASE, configs_gen.ROM_SIZE)
        if not Path(fw_path).is_file():
            logger.error(f"固件不存在或不是普通文件: {fw_path}")
            sys.exit(1)

        logger.info(f"正在解析固件: {fw_path}")
        image = parse_firmware(fw_path, base_addr=base_addr)
        if image is None:
            logger.error(f"无法解析固件: {fw_path}")
            sys.exit(1)

        logger.info(
            f"类型{image.format}, 入口=0x{image.entry_point:x}, "
            + f"段数{len(image.segments)}"
        )
        max_name = max((len(seg.name) for seg in image.segments), default=6)
        max_name = max(max_name, 6)
        for seg in image.segments:
            logger.info(
                f"  {seg.name:<{max_name}s}  vaddr=0x{seg.vaddr:016x}"
                f"  size={fmt_size(len(seg.data)):<10}"
                f"  memsz={fmt_size(seg.memsz):<10}"
            )

        load_offset = 0
        if image.format == "elf":
            # 段落在引导只读存储器内时按链接地址装入, 不施加装载偏移.
            if cls.image_in_rom(image, rom):
                logger.info(
                    f"固件段位于引导只读存储器 [0x{rom.base_addr:x}, "
                    f"0x{rom.end:x}) 内, 不施加装载偏移"
                )
                return image, load_offset
            min_vaddr = min(seg.vaddr for seg in image.segments)
            if min_vaddr >= ram_base:
                return image, load_offset
            load_offset = ram_base
            logger.info(
                f"PIE 固件段偏移 +0x{load_offset:x}"
                f" (min vaddr=0x{min_vaddr:x} < ram_base=0x{ram_base:x})"
            )
        return image, load_offset

    @classmethod
    def prepare_firmware(
        cls,
        ctx: BootContext,
    ) -> None:
        """解析固件并计算装载偏移与程序计数器, 结果写回上下文."""
        platform = ctx.platform
        image, load_offset = cls.load_firmware_image(
            ctx.ns.firmware,
            ctx.ns.base_addr,
            platform.ram.base_addr,
            platform.rom,
        )
        ctx.image = image
        ctx.load_offset = load_offset
        # 判定用 None 比较: 入口地址 0 是合法入参 (sifive_u54 预设即取 0),
        # 用真值判定会把这一取值当作未给出而改用映像入口.
        effective_entry = image.entry_point + load_offset
        ctx.prog_cnt = (
            ctx.ns.prog_cnt if ctx.ns.prog_cnt is not None else effective_entry
        )

    @staticmethod
    def initrd_default_addr(
        path: str,
        platform: PlatformParams,
        fdt_addr: int | None,
        preload_addrs: Iterable[int],
    ) -> int:
        """未给出 --initrd-addr 时的装载地址.

        取 RAM 的上界减去 RAM_INITRD_TOP_OFFSET 字节为上界; 设备树或任一预加载
        载荷的装载地址落在 RAM 内且更低时, 改取其中较低者, 使 initramfs 的区间
        范围与它们不重叠. 自该上界减去文件字节数, 再向下对齐到 2 MiB, 得到区间
        范围的下界.
        """
        top = (
            platform.ram.base_addr
            + platform.ram.size
            - configs_gen.RAM_INITRD_TOP_OFFSET
        )
        candidates = [fdt_addr] if fdt_addr is not None else []
        candidates.extend(preload_addrs)
        for start in candidates:
            if platform.ram.base_addr <= start < top:
                top = start
        size = Path(path).stat().st_size
        return (top - size) & ~0x1FFFFF

    @staticmethod
    def load_kernel_image(
        emu: Emulator,
        kernel: LoadImageSpec | None,
        default_addr: int,
    ) -> None:
        """预载内核 Image 到 RAM, 并登记到已加载映像列表."""
        if kernel is None:
            return
        path = Path(kernel.path)
        if not path.is_file():
            logger.error(f"内核文件不存在或不是普通文件: {path}")
            sys.exit(1)
        data = path.read_bytes()
        if not data:
            logger.error(f"内核文件为空: {path}")
            sys.exit(1)
        addr = default_addr if kernel.addr is None else kernel.addr
        try:
            emu.load_kernel(data, addr, kernel.path)
        except ValueError as exc:
            logger.error(str(exc))
            sys.exit(1)
        logger.info(
            f"内核已预载: {kernel.path} -> PA 0x{addr:x} "
            f"({fmt_size(len(data))})"
        )

    @staticmethod
    def resolve_disk_image(
        ns: argparse.Namespace, chip: dev_tree.ChipDt | None
    ) -> str | None:
        """本次启动交给块设备的镜像路径.

        不使用芯片设备树时只有 --disk 给出才启用块设备. 使用芯片设备树时
        树中的块设备一律启用, 镜像取 --disk 给出的路径, 未给出时取默认镜像.

        Raises:
            SystemExit: 镜像文件不存在.
        """
        if chip is None and ns.disk is None:
            return None
        path = Path(ns.disk) if ns.disk else DEFAULT_DISK_IMAGE
        if not path.is_file():
            logger.error(
                f"磁盘镜像不存在: {path.resolve()}; 用 --disk 指定其他镜像"
            )
            sys.exit(1)
        return str(path)


__all__ = ["ImageLoader"]
