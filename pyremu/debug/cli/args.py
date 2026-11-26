#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""rvdbg 的命令行参数与日志初始化."""

import argparse
import sys

from loguru import logger


def build_arg_parser() -> argparse.ArgumentParser:
    """构建命令行参数解析器."""
    p = argparse.ArgumentParser(
        description="RISC-V Interactive Debugger (rvdbg)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
        "  %(prog)s firmware.bin\n"
        "  %(prog)s firmware.elf --entry-symbol main\n"
        "  %(prog)s app.elf --preload crt0.bin --entry-symbol main\n"
        "  %(prog)s firmware.bin --harts 4 --ram 256M",
    )
    p.add_argument("firmware", help="固件文件路径 (ELF / PE / raw binary)")
    p.add_argument(
        "--base-addr",
        type=lambda x: int(x, 0),
        default=0x80000000,
        help="raw binary 的加载基址 (ELF/PE 时忽略, 默认 0x80000000)",
    )
    p.add_argument(
        "--prog-cnt",
        type=lambda x: int(x, 0),
        default=None,
        help="程序计数器 — 每个 hart 的开始执行地址",
    )
    p.add_argument(
        "--ram-base",
        type=lambda x: int(x, 0),
        default=None,
        help="物理内存基址",
    )
    p.add_argument(
        "--rom-base",
        type=lambda x: int(x, 0),
        default=None,
        help="引导只读存储器基址",
    )
    p.add_argument(
        "--rom-size",
        type=lambda x: int(x, 0),
        default=None,
        help="引导只读存储器大小",
    )
    p.add_argument(
        "--fdt",
        type=lambda x: int(x, 0) if x else None,
        default=-1,
        nargs="?",
        const=-1,
        help="设备树加载地址",
    )
    fdt_source = p.add_mutually_exclusive_group()
    fdt_source.add_argument(
        "--fdt-file",
        type=str,
        default=None,
        metavar="PATH[:ADDR]",
        help="加载预编译 DTB 文件",
    )
    fdt_source.add_argument(
        "--chip-dts",
        type=str,
        default=None,
        metavar="PATH",
        help="按芯片的 DTS 描述装配平台, 并把同一棵树的 blob 交给受调试程序",
    )
    fdt_source.add_argument(
        "--no-fdt",
        action="store_true",
        default=False,
        help="禁用设备树",
    )
    p.add_argument(
        "--harts",
        type=int,
        default=None,
        help="hart 数量",
    )
    p.add_argument(
        "--ram",
        type=str,
        default=None,
        help="RAM 大小",
    )
    p.add_argument(
        "--log-level",
        type=str,
        default="INFO",
        choices=[
            "TRACE",
            "DEBUG",
            "INFO",
            "SUCCESS",
            "WARNING",
            "ERROR",
            "CRITICAL",
        ],
        help="日志级别",
    )
    p.add_argument(
        "--preload",
        type=str,
        default=None,
        help="预加载载荷的文件路径",
    )
    p.add_argument(
        "--preload-addr",
        type=lambda x: int(x, 0),
        default=None,
        help=(
            "预加载载荷的加载地址, 默认 "
            "ram_base + ram_size - RAM_PRELOAD_OFFSET; "
            "落在引导只读存储器的范围内时加载该设备"
        ),
    )
    p.add_argument(
        "--entry-symbol",
        type=str,
        default=None,
        help="目标程序入口符号名，如 'main'",
    )
    p.add_argument(
        "--sym-dir",
        type=str,
        default=None,
        metavar="DIR",
        help="符号文件所在目录, 作为 sym 命令的初始候选目录",
    )
    p.add_argument(
        "--kernel",
        type=str,
        default=None,
        metavar="PATH",
        help="内核 Image 二进制文件, 预载到 RAM",
    )
    p.add_argument(
        "--kernel-addr",
        type=lambda x: int(x, 0),
        default=None,
        metavar="ADDR",
        help="内核 Image 加载地址",
    )
    p.add_argument(
        "--bootargs",
        type=str,
        default=None,
        metavar="ARGS",
        help="内核命令行参数, 写入 DTB /chosen/bootargs",
    )
    p.add_argument(
        "--initrd",
        type=str,
        default=None,
        metavar="PATH",
        help="initramfs 文件, 加载到 RAM 并写入 DTB /chosen",
    )
    p.add_argument(
        "--initrd-addr",
        type=lambda x: int(x, 0),
        default=None,
        metavar="ADDR",
        help="initramfs 加载地址",
    )
    p.add_argument(
        "--disk",
        type=str,
        default=None,
        metavar="PATH",
        help="virtio-blk 磁盘镜像, 挂载为 /dev/vda; 无写权限时只读打开",
    )
    p.add_argument(
        "--hart-logs",
        type=str,
        default=None,
        metavar="DIR",
        help="将各 hart 的串口输出另存到 DIR/hart<N>.log",
    )
    return p


def setup_logger(level: str) -> None:
    """配置 loguru: 彩色输出到 stdout."""
    logger.remove()
    logger.add(
        sys.stdout,
        format=(
            "<green>{time:HH:mm:ss}</green> "
            "[<yellow>{file}:{line}</yellow>|<level>{level}</level>] "
            "<level>{message}</level>"
        ),
        colorize=True,
        level=level,
    )
