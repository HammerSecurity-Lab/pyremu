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
from pyremu.debug.cli.args import ArgParserBuilder
from pyremu.debug.cli.boot import BootLoader
from pyremu.debug.cli.context import BootContext
from pyremu.debug.cli.images import ImageLoader
from pyremu.debug.cli.platform import PlatformLoader
from pyremu.debug.local.backend import LocalBackend
from pyremu.emulator import Emulator

DebuggerEmulator = tuple["Debugger", "Emulator"]


def build_debugger(args: list[str] | None = None) -> DebuggerEmulator:
    """按命令行参数装配模拟器与调试器, 不进入交互循环.

    Returns:
        (调试器, 已载入固件与引导映像的模拟器).
    """
    ns = ArgParserBuilder.build().parse_args(args)
    setup_logger(ns.log_level)

    ctx = BootContext(ns=ns)
    PlatformLoader.prepare_platform(ctx)
    ImageLoader.prepare_firmware(ctx)
    PlatformLoader.prepare_peripherals(ctx)

    emu = Emulator(PlatformLoader.platform_config(ctx), bootargs=ctx.bootargs)
    BootLoader.validate_rootfs_mount(emu)
    try:
        emu.load_firmware(
            ctx.image, load_offset=ctx.load_offset, source=ns.firmware
        )
    except ValueError as exc:
        logger.error(str(exc))
        sys.exit(1)
    if ns.hart_logs and emu.peripherals.uarts:
        emu.peripherals.set_hart_log_dir(ns.hart_logs)
        suffix = (
            "hart<N>.log"
            if len(emu.peripherals.uarts) == 1
            else "hart<N>-uart<M>.log"
        )
        logger.info(f"各 hart 串口输出另存至: {ns.hart_logs}{suffix}")
    for h in emu.harts:
        h.pc = ctx.prog_cnt

    BootLoader.load_boot_images(ctx, emu)
    BootLoader.apply_entry(ctx, emu)

    dbg = Debugger(
        emulator=emu,
        hart_id=0,
        image=ctx.image,
        backend=LocalBackend(emu),
    )
    dbg._fdt_addr = ctx.fdt_addr
    dbg._load_offset = ctx.load_offset

    ImageLoader.load_kernel_image(
        emu,
        ns.kernel,
        default_addr=configs_gen.KERNEL_LOAD_ADDR,
    )

    if ns.sym_dir:
        dbg._sym_mod_dir = str(Path(ns.sym_dir).expanduser().resolve())
        logger.info(f"符号候选目录: {dbg._sym_mod_dir}")
    return dbg, emu


def debugger(args: list[str] | None = None) -> None:
    """命令行入口: 加载固件并启动交互调试器."""
    dbg, emu = build_debugger(args)
    dbg.repl()
    dropped = sum(uart.tx_dropped_bytes for _n, uart in emu.peripherals.uarts)
    if dropped == 0:
        return
    logger.warning(
        f"UART: dropped {dropped} bytes of console output",
        file=sys.stderr,
    )


__all__ = ["build_debugger", "debugger"]
