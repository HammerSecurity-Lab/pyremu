#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""rvdbg 的命令行参数与日志初始化."""

import argparse
import sys

from loguru import logger

from pyremu.preload.preloader import PreloadSpec


def parse_fdt_file_arg(value: str) -> str:
    """校验 --fdt-file 的 PATH[:ADDR] 语法并原样返回.

    地址部分的语法在参数解析阶段拒绝, 装载阶段不再需要处理该错误.
    """
    _, sep, addr = value.rpartition(":")
    if not sep:
        return value
    try:
        int(addr, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"设备树文件地址非法: {value}"
        ) from exc
    return value


def parse_preload_arg(value: str) -> tuple[PreloadSpec, ...]:
    """解析 PATH:ADDR[:SIZE] 形式的预加载请求, 逗号分隔可给出多个."""
    specs: list[PreloadSpec] = []
    for raw_item in value.split(","):
        item = raw_item.strip()
        if not item:
            raise argparse.ArgumentTypeError("预加载请求为空")
        parts = item.rsplit(":", 2)
        if len(parts) < 2 or not parts[0]:
            raise argparse.ArgumentTypeError(
                f"预加载请求须为 PATH:ADDR[:SIZE]: {item}"
            )
        try:
            addr = int(parts[1], 0)
            size = int(parts[2], 0) if len(parts) == 3 else None
        except ValueError as exc:
            raise argparse.ArgumentTypeError(
                f"预加载请求的地址或尺寸非法: {item}"
            ) from exc
        if size is not None and size < 0:
            raise argparse.ArgumentTypeError(
                f"预加载请求的尺寸不能为负: {item}"
            )
        specs.append(PreloadSpec(parts[0], addr, size))
    return tuple(specs)


class AppendPreload(argparse.Action):
    """累积多个 --preload, 并把逗号分隔的请求展开到同一列表."""

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: tuple[PreloadSpec, ...],
        option_string: str | None = None,
    ) -> None:
        specs = list(getattr(namespace, self.dest, None) or [])
        specs.extend(values)
        setattr(namespace, self.dest, specs)


def build_arg_parser() -> argparse.ArgumentParser:
    """构建命令行参数解析器."""
    p = argparse.ArgumentParser(
        description="RISC-V Interactive Debugger (rvdbg)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
        "  %(prog)s firmware.bin\n"
        "  %(prog)s firmware.elf --entry-symbol main\n"
        "  %(prog)s app.elf --preload crt0.bin:0x87fe0000 --entry-symbol main\n"
        "  %(prog)s firmware.bin --harts 4 --ram-size 256M",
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
        type=parse_fdt_file_arg,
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
        "--ram-size",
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
        type=parse_preload_arg,
        action=AppendPreload,
        default=[],
        metavar="PATH:ADDR[:SIZE][,...]",
        help=(
            "预加载载荷、加载地址与占用字节数; 可重复, 每项可用逗号分隔"
            " 多个载荷. 第一项的入口为执行起点"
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
