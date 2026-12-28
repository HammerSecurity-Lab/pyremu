#!/usr/bin/env python3
# -*- coding: utf-8
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""设备树、预加载载荷与入口符号的装配."""

import argparse
from pathlib import Path
import sys

from loguru import logger

from pyremu import configs_gen
from pyremu.debug.cli.context import BootContext, PreloadInfo
from pyremu.debug.cli.images import ImageLoader
from pyremu.emulator import Emulator
from pyremu.peripheral.consts import VIRTIO_MMIO_SIZE
from pyremu.platform import PlatformConfig
from pyremu.preload import Preloader
from pyremu.utils import dev_tree
from pyremu.utils.dev_tree.passes.walk_dts import DtDeviceNodes
from pyremu.utils.parse_bin import FirmwareImage
from pyremu.utils.type_aux.string import fmt_size


class BootLoader:
    """设备树、预加载载荷与入口符号的装配."""

    VIRTIO_BLK_DEVICE = dev_tree.DtDeviceRequest(
        "virtio", "virtio,mmio", VIRTIO_MMIO_SIZE
    )

    @classmethod
    def validate_rootfs_mount(
        cls,
        emu: Emulator,
    ) -> None:
        """拒绝在只读块设备上以 rw 挂载.

        块设备打不开可写句柄时回退为只读, 写请求会被设备静默忽略. 内核命令行
        含 rw 表示本次启动要求可写根文件系统; 不解析 root= 的写法, 因为设备
        可以用 /dev/vdX、UUID 或 PARTUUID 给出, 只要命令行要求 rw 而本次的
        块设备只读, 就在启动前明确报告.

        Raises:
            SystemExit: 块设备只读而命令行要求 rw.
        """
        blk = emu.peripherals.get("virtio_blk")
        if blk is None or not blk.read_only:
            return
        if "rw" not in (emu.boot_state.bootargs or "").split():
            return
        logger.error(
            f"块设备镜像不可写: {blk.image_path}; 命令行要求 rw 挂载. "
            "请把镜像改为当前用户可写, 或把启动参数改为 ro."
        )
        sys.exit(1)

    @classmethod
    def default_fdt_addr(
        cls,
        ram_base: int,
        ram_size: int,
        rom_base: int,
        is_rom_boot: bool,
    ) -> int:
        """设备树的默认加载地址.

        从引导只读存储器启动时, 设备树随该存储器的镜像位于基址加
        ROM_DTB_OFFSET, 与零阶段引导程序按 _start + 0x10000 算出的地址一致.
        其余情形由模拟器交付设备树, 取 ram_base + ram_size - RAM_DTB_OFFSET,
        见 mk/memory-defs.mk.
        """
        if is_rom_boot:
            return rom_base + configs_gen.ROM_DTB_OFFSET
        return ram_base + ram_size - configs_gen.RAM_DTB_OFFSET

    @classmethod
    def fdt_load_addr(
        cls,
        ns: argparse.Namespace,
        default_addr: int,
    ) -> int | None:
        """本次启动的设备树装载地址; 不装载设备树时为 None.

        --no-fdt 不装载. 给出 --fdt-file 时取文件名后缀的地址, 没有后缀时取
        default_addr. 给出 --fdt-addr 时取其值, 取值 -1 表示取 default_addr,
        取值 0 表示未给出.
        """
        if ns.no_fdt:
            return None
        if ns.fdt_file:
            parts = ns.fdt_file.rsplit(":", 1)
            return int(parts[1], 0) if len(parts) > 1 else default_addr
        if ns.fdt_addr:
            return default_addr if ns.fdt_addr == -1 else ns.fdt_addr
        return None

    @classmethod
    def load_fdt(
        cls,
        emu: Emulator,
        ns: argparse.Namespace,
        addr: int | None,
    ) -> None:
        """按 CLI 参数把设备树写入 addr; addr 为 None 时不装载.

        --fdt-file 装载文件中的 blob, 其余情形装载默认设备树. addr 由
        fdt_load_addr 给出.
        """
        if addr is None:
            return
        if ns.fdt_file:
            emu.load_dtb_file(ns.fdt_file.rsplit(":", 1)[0], addr=addr)
            return
        emu.load_default_dtb(addr)

    @classmethod
    def supplement_devices(
        cls,
        cfg: PlatformConfig,
        chip: dev_tree.ChipDt,
    ) -> DtDeviceNodes:
        """本次启动要补充到设备树中的设备节点.

        芯片树中没有块设备节点而模拟器注册了块设备时, 补充一个
        virtio-mmio 节点, 使受调试程序能在树中找到它. 树中已声明该设备或
        本次启动没有启用块设备时为空.
        """
        if chip.periph.virtio_blk is not None:
            return ()
        devices: list[dev_tree.DtDeviceNode] = []
        entries_fn = getattr(cfg.periph, "virtio_blk_entries", None)
        if entries_fn is not None:
            entries = entries_fn()
        else:
            entries = (
                (
                    0,
                    "virtio_blk",
                    cfg.periph.virtio_blk_base,
                    cfg.periph.virtio_blk_irq,
                    "",
                ),
            )
        for index, _name, base, irq, image in entries:
            image_path = cfg.disk_image if index == 0 else image
            if not base or not image_path:
                continue
            region = dev_tree.DtRegion(base, VIRTIO_MMIO_SIZE)
            devices.append(cls.VIRTIO_BLK_DEVICE.placed(region, irq))
        return tuple(devices)

    @classmethod
    def load_chip_fdt(
        cls,
        emu: Emulator,
        chip: dev_tree.ChipDt,
        addr: int | None,
    ) -> None:
        """把芯片设备树改写出的 blob 写入 addr; addr 为 None 时不装载."""
        if addr is None:
            return
        cfg = emu.config
        initrd = emu.boot_state.initrd
        try:
            blob = dev_tree.chip_dt_to_dtb(
                chip,
                dev_tree.DeliveredTree(
                    ram=dev_tree.DtRegion(cfg.ram_base, cfg.ram_size),
                    bootargs=emu.boot_state.bootargs,
                    initrd=(
                        None if initrd is None else (initrd.start, initrd.end)
                    ),
                    reserved_ranges=cfg.reserved_memory_ranges,
                    devices=cls.supplement_devices(cfg, chip),
                    harts_num=cfg.harts_num,
                ),
                report=logger.warning,
            )
        except ValueError as exc:
            logger.error(f"无法改写芯片设备树: {exc}")
            sys.exit(1)
        emu.load_dtb_blob(addr, blob)

    @classmethod
    def setup_preload(
        cls,
        emu: Emulator,
        ns: argparse.Namespace,
    ) -> PreloadInfo:
        """预加载全部载荷, 返回 (入口地址, 占用字节数) 的列表.

        未给出 --preload 时返回空列表. 每项各自携带路径、地址与占用尺寸;
        尺寸缺省时取文件字节数.
        """
        specs = ns.preload or []
        if not specs:
            return []
        preloader = Preloader(emu)
        preload_info: PreloadInfo = []
        for spec in specs:
            path = Path(spec.path)
            if not path.is_file():
                raise ValueError(f"预加载载荷不存在或不是普通文件: {path}")
            size = spec.size
            if size is None:
                size = path.stat().st_size
            entry = preloader.inject_file(spec.path, spec.addr, size=size)
            logger.info(
                f"预加载载荷: {spec.path} -> 0x{entry:x} ({fmt_size(size)})"
            )
            preload_info.append((entry, size))
        return preload_info

    @classmethod
    def setup_entry_symbol(
        cls,
        emu: Emulator,
        image: FirmwareImage,
        entry_symbol: str,
    ) -> int | None:
        """将 *entry_symbol* 的地址写入 a0 (x10), 返回符号 VA."""
        target_entry = image.symbols.get(entry_symbol)
        if target_entry is None:
            logger.error(f"符号不存在: {entry_symbol}")
            sys.exit(1)
        for h in emu.harts:
            h.write_gpr(10, target_entry)
        logger.info(f"a0 <- {entry_symbol} = 0x{target_entry:x}")
        return target_entry

    @classmethod
    def load_boot_images(
        cls,
        ctx: BootContext,
        emu: Emulator,
    ) -> None:
        """装载 initramfs、设备树与预加载载荷, 结果写回上下文.

        initramfs 必须先于设备树装入, 其区间范围写入 /chosen. 装载位置越出或与
        已装入内容的区间范围重叠时报告原因并终止进程.
        """
        ns = ctx.ns
        platform = ctx.platform
        preload_specs = ns.preload or []
        # 复位地址取第一个预加载载荷的地址; 未给出载荷时取固件入口. 复位地址落在
        # 引导只读存储器内时从该存储器启动.
        is_preload_boot = bool(preload_specs)
        reset_addr = preload_specs[0].addr if is_preload_boot else ctx.prog_cnt
        is_rom_boot = bool(platform.rom.base_addr) and platform.rom.contains(
            reset_addr
        )
        default_addr = cls.default_fdt_addr(
            platform.ram.base_addr,
            platform.ram.size,
            platform.rom.base_addr,
            is_rom_boot,
        )
        # 地址语法已在参数解析阶段校验, 此处只做纯计算.
        fdt_addr = cls.fdt_load_addr(ns, default_addr)
        try:
            # initramfs 必须先于设备树装入, 其区间范围写入 /chosen.
            if ns.initrd is not None:
                initrd_addr = (
                    ns.initrd.addr
                    if ns.initrd.addr is not None
                    else ImageLoader.initrd_default_addr(
                        ns.initrd.path,
                        platform,
                        fdt_addr,
                        [spec.addr for spec in preload_specs],
                    )
                )
                emu.load_initrd(ns.initrd.path, initrd_addr)
            if ctx.chip is not None:
                cls.load_chip_fdt(emu, ctx.chip, fdt_addr)
            else:
                cls.load_fdt(emu, ns, fdt_addr)
            ctx.preload_info = cls.setup_preload(emu, ns)
        except (ValueError, FileNotFoundError) as exc:
            logger.error(str(exc))
            sys.exit(1)

        ctx.fdt_addr = fdt_addr
        if fdt_addr is not None:
            fdt_note = f", FDT=0x{fdt_addr:x}"
        else:
            fdt_note = ", DTB=off" if ns.no_fdt else ""
        logger.info(
            f"固件已写入物理内存, {platform.harts_num} hart(s) 就绪, "
            f"PC=0x{ctx.prog_cnt:x}{fdt_note}"
        )

    @classmethod
    def apply_entry(
        cls,
        ctx: BootContext,
        emu: Emulator,
    ) -> None:
        """按预加载载荷与入口符号确定各 hart 的 PC, 并写入启动地址寄存器."""
        if ctx.ns.entry_symbol:
            ctx.target_entry = cls.setup_entry_symbol(
                emu, ctx.image, ctx.ns.entry_symbol
            )
        # 判定用 None 比较: 预加载载荷与入口符号都可以落在地址 0.
        if ctx.preload_info:
            for h in emu.harts:
                h.pc = ctx.preload_info[0][0]
        elif ctx.target_entry is not None:
            for h in emu.harts:
                h.pc = ctx.target_entry
            logger.warning(
                "无 --preload, 直接跳转到入口 (未设置 sp/gp, 可能出错)"
            )
        emu.set_boot_addrs()


__all__ = ["BootLoader"]
