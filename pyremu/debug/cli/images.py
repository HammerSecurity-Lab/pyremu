#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""固件、内核、initramfs 与磁盘镜像的装载."""

import argparse
from pathlib import Path
import sys

from loguru import logger

from pyremu import configs_gen
from pyremu.basic_types import AddrRange
from pyremu.debug.cli.context import BootContext
from pyremu.debug.types import ImageKind, LoadedImage
from pyremu.emulator import Emulator
from pyremu.platform import PlatformParams
from pyremu.utils import dev_tree
from pyremu.utils.parse_bin import FirmwareImage, parse_firmware
from pyremu.utils.str_aux import fmt_size

# 设备树未声明块设备时交给它的镜像, 相对仓库根目录解析, 不依赖当前工作目录.
DEFAULT_DISK_IMAGE = (
    Path(__file__).resolve().parent.parent.parent
    / "bsp"
    / "setup-rootfs"
    / "debootstrap"
    / "riscv-sd.ext4"
)


def image_in_rom(
    image: FirmwareImage,
    rom_base: int,
    rom_size: int,
) -> bool:
    """判断固件的全部段是否落在引导只读存储器内; rom_base 取 0 时恒为 False.

    引导只读存储器基址取 0 表示不注册该设备, 此时任何映像都不从它启动.
    """
    if not rom_base:
        return False
    rom = AddrRange(rom_base, rom_size)
    if not image.segments:
        return rom.contains(image.entry_point)
    start = min(seg.vaddr for seg in image.segments)
    end = max(seg.vaddr + seg.memsz for seg in image.segments)
    return rom.contains_range(start, end - start)


def load_firmware_image(
    fw_path: str,
    base_addr: int,
    ram_base: int,
    rom_base: int = configs_gen.ROM_BASE,
    rom_size: int = configs_gen.ROM_SIZE,
) -> tuple[FirmwareImage, int]:
    """解析固件并计算装载偏移.

    返回 (image, load_offset). 段的链接地址最小值不低于 ram_base, 或全部段落在
    引导只读存储器内时偏移为 0; 其余 ELF 固件按链接地址加 ram_base 装入.
    """
    if not Path(fw_path).exists():
        logger.error(f"文件不存在: {fw_path}")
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
        if image_in_rom(image, rom_base, rom_size):
            logger.info(
                f"固件段位于引导只读存储器 [0x{rom_base:x}, "
                f"0x{rom_base + rom_size:x}) 内, 不施加装载偏移"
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


def prepare_firmware(ctx: BootContext) -> None:
    """解析固件并计算装载偏移与程序计数器, 结果写回上下文."""
    platform = ctx.platform
    image, load_offset = load_firmware_image(
        ctx.ns.firmware,
        ctx.ns.base_addr,
        platform.ram.base_addr,
        platform.rom.base_addr,
        platform.rom.size,
    )
    ctx.image = image
    ctx.load_offset = load_offset
    # 判定用 None 比较: 入口地址 0 是合法入参 (sifive_u54 预设即取 0), 用真值
    # 判定会把这一取值当作未给出而改用映像入口.
    effective_entry = image.entry_point + load_offset
    ctx.prog_cnt = (
        ctx.ns.prog_cnt if ctx.ns.prog_cnt is not None else effective_entry
    )


def firmware_span(image: FirmwareImage, load_offset: int) -> tuple[int, int]:
    """固件装入 RAM 后的物理区间; 映像没有段时取入口地址处的空区间."""
    if not image.segments:
        start = image.entry_point + load_offset
        return start, start
    start = min(seg.vaddr for seg in image.segments) + load_offset
    end = max(seg.vaddr + seg.memsz for seg in image.segments) + load_offset
    return start, end


def record_loaded_images(dbg, ctx: BootContext) -> None:
    """把各入参装入的映像登记到调试器, 供 bins-info 与 restart 使用."""
    emu = dbg._emu
    start, end = firmware_span(ctx.image, dbg._load_offset)
    dbg._bins_images[ImageKind.FIRMWARE] = LoadedImage(
        ctx.ns.firmware, start, end - start
    )
    if ctx.preload_info is not None and ctx.ns.preload:
        entry, size = ctx.preload_info
        dbg._bins_images[ImageKind.PRELOAD] = LoadedImage(
            ctx.ns.preload, entry, size
        )
    initrd = emu.initrd
    if initrd is not None and ctx.ns.initrd:
        dbg._bins_images[ImageKind.INITRD] = LoadedImage(
            ctx.ns.initrd, initrd.start, initrd.end - initrd.start
        )
    if (
        ctx.ns.fdt_file
        and dbg._fdt_addr is not None
        and emu.dtb_addr == dbg._fdt_addr
    ):
        dbg._bins_images[ImageKind.FDT] = LoadedImage(
            ctx.ns.fdt_file.rsplit(":", 1)[0], dbg._fdt_addr, emu.dtb_size
        )


def initrd_default_addr(
    path: str,
    platform: PlatformParams,
    fdt_addr: int | None,
    preload_addr: int | None,
) -> int:
    """未给出 --initrd-addr 时的装载地址.

    取 RAM 的上界减去 RAM_PRELOAD_OFFSET 字节为上界, 该位置低于设备树与
    预加载载荷的默认位置; 设备树或预加载载荷的装载地址落在 RAM 内且更低
    时, 改取其中较低者, 使 initramfs 的区间范围与两者不重叠. 自该上界减去
    文件字节数, 再向下对齐到 2 MiB, 得到区间范围的下界.
    """
    top = (
        platform.ram.base_addr
        + platform.ram.size
        - configs_gen.RAM_PRELOAD_OFFSET
    )
    for start in (fdt_addr, preload_addr):
        if start is not None and platform.ram.base_addr <= start < top:
            top = start
    size = Path(path).stat().st_size
    return (top - size) & ~0x1FFFFF


def load_kernel_image(
    emu: Emulator,
    kernel_path: str,
    kernel_addr: int | None,
    default_addr: int,
) -> tuple[str, int, int] | None:
    """预载内核 Image 到 RAM, 返回 (path, addr, 字节数)."""
    if kernel_path is None:
        return None
    addr = kernel_addr if kernel_addr is not None else default_addr
    data = Path(kernel_path).read_bytes()
    emu.bus.write_ram_direct(addr, data)
    logger.info(
        f"内核已预载: {kernel_path} -> PA 0x{addr:x} ({fmt_size(len(data))})"
    )
    return kernel_path, addr, len(data)


def resolve_disk_image(
    ns: argparse.Namespace, chip: dev_tree.ChipDt | None
) -> str | None:
    """本次启动交给块设备的镜像路径.

    不使用芯片设备树时只有 --disk 给出才启用块设备. 使用芯片设备树时树中的块设备
    一律启用, 镜像取 --disk 给出的路径, 未给出时取默认镜像.

    Raises:
        SystemExit: 镜像文件不存在.
    """
    if chip is None:
        return ns.disk
    path = Path(ns.disk) if ns.disk else DEFAULT_DISK_IMAGE
    if not path.is_file():
        logger.error(
            f"磁盘镜像不存在: {path.resolve()}; 用 --disk 指定其他镜像"
        )
        sys.exit(1)
    return str(path)
