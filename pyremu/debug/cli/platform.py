#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""平台配置解析: 芯片设备树、平台参数与外设配置装配."""

import argparse
import sys

from loguru import logger

from pyremu import configs_gen
from pyremu.basic_types import AddrRange, OptionalInts
from pyremu.debug.cli.context import BootContext
from pyremu.debug.cli.images import ImageLoader
from pyremu.defaults.boot import DEFAULT_ROOTFS_BOOTARGS
from pyremu.platform import (
    ChipPeripheralConfig,
    PeripheralConfig,
    PlatformConfig,
    PlatformParams,
)
from pyremu.utils import dev_tree
from pyremu.utils.type_aux.string import parse_size

PlatformDevices = tuple[PeripheralConfig, str | None, str | None]


class PlatformLoader:
    """从命令行参数与芯片设备树解析并装配平台配置."""

    @classmethod
    def load_chip_dts(
        cls,
        path: str | None,
    ) -> dev_tree.ChipDt | None:
        """读取 --chip-dts 给出的芯片设备树; 未给出时返回 None."""
        if path is None:
            return None
        try:
            chip = dev_tree.parse_chip_dts(path)
        except Exception as exc:
            logger.error(f"无法解析芯片设备树 {path}: {exc}")
            sys.exit(1)
        logger.info(
            f"芯片设备树: {path}, hart 数={chip.harts_num}, "
            f"RAM={dev_tree.region_text(chip.ram)}, "
            f"引导只读存储器={dev_tree.region_text(chip.rom)}, "
            f"启动地址寄存器={dev_tree.region_text(chip.boot_addr)}"
        )
        return chip

    @staticmethod
    def _pick(
        values: OptionalInts,
        default: int,
    ) -> int:
        """取第一个非 None 的取值; 全部为 None 时取 default."""
        for value in values:
            if value is not None:
                return value
        return default

    @staticmethod
    def _chip_isa(
        chip: dev_tree.ChipDt | None,
    ) -> str | None:
        """芯片设备树声明的扩展集合, 以旧式 ISA 字符串给出.

        ``riscv,isa`` 与 ``riscv,isa-extensions`` 两处声明合并为一项: 前者作
        首段, 后者的各扩展名以 ``_`` 相接. 两处都未声明时返回 None, 由调用方
        取平台默认值.
        """
        if chip is None:
            return None
        parts = [part for part in (chip.isa, chip.isa_extensions) if part]
        if not parts:
            return None
        return "_".join(part.replace(" ", "_") for part in parts)

    @staticmethod
    def _reject_per_hart_difference(
        chip: dev_tree.ChipDt,
    ) -> None:
        """设备树为各 hart 声明了不同取值时报告冲突并终止.

        模拟器对全部 hart 使用同一份配置, 无法按 hart 分别实现.
        """
        differing = chip.differing_attrs()
        for name, values in differing.items():
            detail = ", ".join(
                f"hart{hid}={val}" for hid, val in sorted(values.items())
            )
            logger.error(f"芯片设备树为各 hart 声明了不同的 {name}: {detail}")
        if differing:
            logger.error("模拟器只支持各 hart 相同的配置, 无法装配该平台")
            sys.exit(1)

    @classmethod
    def resolve_platform(
        cls,
        ns: argparse.Namespace,
        chip: dev_tree.ChipDt | None,
    ) -> PlatformParams:
        """合并命令行与芯片设备树的取值.

        命令行显式给出的取值优先, 其次是芯片设备树中的描述, 两者都没有时取
        configs_gen 给出的平台默认值. 树中没有描述某项时按未给出处理.

        hart 数取 min(max(1, 命令行或默认值给出的请求值), max(1, 树中 CPU
        节点数)): 客机看到的 CPU 数由交给它的设备树决定, 装配多于该数的 hart
        无法被启动. 未给出芯片设备树时不设该上限.

        PMP 条目数取芯片设备树与 configs_gen 中的较大者, 使实际实现的条目数
        不低于任一来源的声明. 模拟器的 PMP 寄存器由 configs_gen 的取值定义,
        设备树声明的条目数超过该值时无法装配, 报告冲突后终止模拟.

        设备树为各 hart 声明了不同的取值时, 模拟器只支持各 hart 相同的配置,
        同样报告冲突后终止模拟.
        """
        tree_harts: int | None = None
        tree_ram_base: int | None = None
        tree_ram_size: int | None = None
        tree_rom_base: int | None = None
        tree_rom_size: int | None = None
        tree_timebase: int | None = None
        tree_pmp: int | None = None
        if chip is not None:
            tree_harts = chip.harts_num if chip.harts_num > 0 else None
            tree_timebase = chip.timebase_freq
            tree_pmp = chip.pmp_entries
            if chip.ram is not None:
                tree_ram_base = chip.ram.base
                tree_ram_size = chip.ram.size
            if chip.rom is not None:
                tree_rom_base = chip.rom.base
                tree_rom_size = chip.rom.size
        cli_ram_size = (
            parse_size(ns.ram_size) if ns.ram_size is not None else None
        )
        requested_harts = max(1, cls._pick((ns.harts, tree_harts), default=1))
        if chip is not None:
            requested_harts = min(requested_harts, max(1, chip.harts_num))
            cls._reject_per_hart_difference(chip)
        pmp_entries = max(tree_pmp or 0, configs_gen.PMP_ENTRIES)
        if pmp_entries > configs_gen.PMP_ENTRIES:
            logger.error(
                f"芯片设备树声明了 {pmp_entries} 项 PMP, 模拟器按配置实现 "
                f"{configs_gen.PMP_ENTRIES} 项, 无法装配该平台"
            )
            sys.exit(1)
        requests = ns.need_reserved_memory
        return PlatformParams(
            harts_num=requested_harts,
            ram=AddrRange(
                cls._pick(
                    (ns.ram_base, tree_ram_base),
                    default=configs_gen.RAM_BASE,
                ),
                cls._pick(
                    (cli_ram_size, tree_ram_size),
                    default=configs_gen.RAM_SIZE,
                ),
            ),
            rom=AddrRange(
                cls._pick(
                    (ns.rom_base, tree_rom_base),
                    default=configs_gen.ROM_BASE,
                ),
                cls._pick(
                    (ns.rom_size, tree_rom_size),
                    default=configs_gen.ROM_SIZE,
                ),
            ),
            timebase_freq=cls._pick(
                (tree_timebase,),
                default=configs_gen.TIMER_FREQ,
            ),
            pmp_entries=pmp_entries,
            isa=cls._pick(
                (cls._chip_isa(chip),),
                default=configs_gen.ISA,
            ),
            reserved_memory=(tuple(requests) if requests is not None else None),
        )

    @staticmethod
    def build_peripheral_config(
        ns: argparse.Namespace,
        chip: dev_tree.ChipDt | None,
        platform: PlatformParams,
    ) -> PlatformDevices:
        """按芯片设备树或 CLI 参数创建外设配置、内核命令行参数与块设备镜像.

        给出芯片设备树时外设区间全部取自该树, 树中没有块设备节点时按块设备
        镜像在树中未占用的内存范围补充一个; 否则各设备的基址取mk/下生成的
        默认值, --disk给出时按该镜像启用 virtio-blk. 未显式给出 --bootargs
        且启用了virtio-blk时提供默认根挂载参数, 只读, 根文件系统位于 ext4
        分区.
        """
        disk_image = ImageLoader.resolve_disk_image(ns, chip)
        if chip is not None:
            periph = ChipPeripheralConfig.from_chip(chip)
            ChipPeripheralConfig.add_missing_block_device(
                periph, chip, platform
            )
            return periph, ns.bootargs, disk_image
        periph = PeripheralConfig()
        if not disk_image or ns.bootargs is not None:
            return periph, ns.bootargs, disk_image
        return periph, DEFAULT_ROOTFS_BOOTARGS, disk_image

    @classmethod
    def prepare_platform(cls, ctx: BootContext) -> None:
        """读取芯片设备树并解析平台参数, 结果写回上下文."""
        ctx.chip = cls.load_chip_dts(ctx.ns.chip_dts)
        ctx.platform = cls.resolve_platform(ctx.ns, ctx.chip)

    @classmethod
    def prepare_peripherals(cls, ctx: BootContext) -> None:
        """按芯片设备树或命令行参数装配外设配置, 结果写回上下文."""
        try:
            periph, bootargs, disk_image = cls.build_peripheral_config(
                ctx.ns, ctx.chip, ctx.platform
            )
        except ValueError as exc:
            logger.error(str(exc))
            sys.exit(1)
        ctx.periph = periph
        ctx.bootargs = bootargs
        ctx.disk_image = disk_image

    @staticmethod
    def platform_config(ctx: BootContext) -> PlatformConfig:
        """把平台参数与外设配置装配为模拟器配置.

        未显式声明保留区间时取平台默认值, 其中超出主存的区间不写入配置.
        """
        platform = ctx.platform
        if platform.reserved_memory is None:
            defaults = PlatformConfig.default_reserved_memory_ranges()
            ranges = [
                (base, size)
                for base, size in defaults
                if platform.ram.contains_range(base, size)
            ]
        else:
            ranges = [
                (item.base, item.size) for item in platform.reserved_memory
            ]
        return PlatformConfig(
            harts_num=platform.harts_num,
            ram_size=platform.ram.size,
            ram_base=platform.ram.base_addr,
            rom_base=platform.rom.base_addr,
            rom_size=platform.rom.size,
            prog_cnt=ctx.prog_cnt,
            periph=ctx.periph,
            disk_image=ctx.disk_image,
            timebase_freq=platform.timebase_freq,
            pmp_entries=platform.pmp_entries,
            isa=platform.isa,
            reserved_memory_ranges=ranges,
        )


__all__ = ["PlatformLoader"]
