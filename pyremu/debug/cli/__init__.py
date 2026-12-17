#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""rvdbg 命令行入口: 依次装配平台、固件与引导映像, 随后进入交互调试器.

各步骤按职责位于同包下的模块:
``args`` 解析命令行与配置日志, ``platform`` 读取芯片设备树并解析平台与外设,
``images`` 装载固件、内核、initramfs 与磁盘镜像, ``boot`` 装载设备树、预加载
载荷与入口符号, ``context`` 保存跨越多个步骤的装配状态.
"""

from pathlib import Path
import sys

from loguru import logger

from pyremu import configs_gen
from pyremu.cli import setup_logger
from pyremu.debug import Debugger
from pyremu.debug.cli.args import build_arg_parser
from pyremu.debug.cli.boot import (
    apply_entry,
    load_boot_images,
    validate_rootfs_mount,
)
from pyremu.debug.cli.context import BootContext
from pyremu.debug.cli.images import load_kernel_image, prepare_firmware
from pyremu.debug.cli.platform import (
    platform_config,
    prepare_peripherals,
    prepare_platform,
)
from pyremu.debug.local.backend import LocalBackend
from pyremu.emulator import Emulator


def build_debugger(args: list[str] | None = None) -> tuple[Debugger, Emulator]:
    """按命令行参数装配模拟器与调试器, 不进入交互循环.

    Returns:
        (调试器, 已载入固件与引导映像的模拟器).
    """
    ns = build_arg_parser().parse_args(args)
    setup_logger(ns.log_level)

    ctx = BootContext(ns=ns)
    prepare_platform(ctx)
    prepare_firmware(ctx)
    prepare_peripherals(ctx)

    emu = Emulator(platform_config(ctx), bootargs=ctx.bootargs)
    validate_rootfs_mount(emu)
    try:
        emu.load_firmware(
            ctx.image, load_offset=ctx.load_offset, source=ns.firmware
        )
    except ValueError as exc:
        logger.error(str(exc))
        sys.exit(1)
    if ns.hart_logs and emu.peripherals.get("uart"):
        emu.peripherals.get("uart").set_hart_log_dir(ns.hart_logs)
        logger.info(f"各 hart 串口输出另存至: {ns.hart_logs}hart<N>.log")
    for h in emu.harts:
        h.pc = ctx.prog_cnt

    load_boot_images(ctx, emu)
    apply_entry(ctx, emu)

    dbg = Debugger(
        emulator=emu,
        hart_id=0,
        image=ctx.image,
        backend=LocalBackend(emu),
    )
    dbg._fdt_addr = ctx.fdt_addr
    dbg._load_offset = ctx.load_offset

    load_kernel_image(
        emu,
        ns.kernel,
        ns.kernel_addr,
        default_addr=ctx.platform.ram.base_addr
        + configs_gen.FW_RESERVED_MEM_SIZE,
    )

    if ns.sym_dir:
        dbg._sym_mod_dir = str(Path(ns.sym_dir).expanduser().resolve())
        logger.info(f"符号候选目录: {dbg._sym_mod_dir}")
    return dbg, emu


def debugger(args: list[str] | None = None) -> None:
    """命令行入口: 加载固件并启动交互调试器."""
    dbg, emu = build_debugger(args)
    dbg.repl()
    uart = emu.peripherals.get("uart")
    if uart is None or uart.tx_dropped_bytes == 0:
        return
    logger.warning(
        f"UART: dropped {uart.tx_dropped_bytes} bytes of console output",
        file=sys.stderr,
    )


__all__ = ["build_debugger", "debugger"]
