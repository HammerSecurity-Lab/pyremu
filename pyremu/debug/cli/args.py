#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""rvdbg 的命令行参数与日志初始化."""

import argparse
from dataclasses import dataclass

from pyremu.cli import add_log_level, build_parser
from pyremu.platform import ReservedMemoryRequest
from pyremu.preload.preloader import PreloadSpec
from pyremu.utils.wrapper import raise_as


@dataclass(frozen=True, slots=True)
class LoadImageSpec:
    """单个内核或 initramfs 的路径与可选加载地址."""

    path: str
    addr: int | None = None


class AppendReservedMem(argparse.Action):
    """累积多个 --need-reserved-memory, 并把逗号分隔的声明展开到同一列表."""

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: tuple[ReservedMemoryRequest, ...],
        option_string: str | None = None,
    ) -> None:
        specs = list(vars(namespace).get(self.dest, None) or [])
        specs.extend(values)
        setattr(namespace, self.dest, specs)


class AppendPreload(argparse.Action):
    """累积多个 --preload, 并把逗号分隔的请求展开到同一列表."""

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: tuple[PreloadSpec, ...],
        option_string: str | None = None,
    ) -> None:
        specs = list(vars(namespace).get(self.dest, None) or [])
        specs.extend(values)
        setattr(namespace, self.dest, specs)


class ArgParserBuilder:
    """构建 rvdbg 命令行参数解析器."""

    RESERVED_MEM_GRAMMAR = "item ::= BASE ':' SIZE (':' NAME (':' PURPOSE)?)?"

    @classmethod
    def parse_fdt_file_arg(
        cls,
        value: str,
    ) -> str:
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

    @classmethod
    def parse_reserved_mem_arg(
        cls,
        value: str,
    ) -> tuple[ReservedMemoryRequest, ...]:
        """解析保留内存声明.

        文法::

            reserved ::= item (',' item)*
            item     ::= BASE ':' SIZE (':' NAME (':' PURPOSE)?)?
        """
        specs: list[ReservedMemoryRequest] = []
        for raw_item in value.split(","):
            item = raw_item.strip()
            if not item:
                raise argparse.ArgumentTypeError("保留内存声明为空")
            parts = item.split(":", 3)
            if len(parts) < 2:
                raise argparse.ArgumentTypeError(
                    f"保留内存声明不符合 {cls.RESERVED_MEM_GRAMMAR}: {item}"
                )
            with raise_as(
                ValueError,
                argparse.ArgumentTypeError(
                    f"保留内存声明的地址或大小非法: {item}"
                ),
            ):
                base = int(parts[0], 0)
                size = int(parts[1], 0)
            if base < 0 or size <= 0:
                raise argparse.ArgumentTypeError(
                    f"保留内存声明的地址不能为负, 大小须大于 0: {item}"
                )
            name = parts[2] if len(parts) >= 3 else ""
            purpose = parts[3] if len(parts) == 4 else ""
            specs.append(
                ReservedMemoryRequest(
                    name or f"reserved-{len(specs)}",
                    base,
                    size,
                    purpose,
                )
            )
        return tuple(specs)

    @classmethod
    def parse_load_image_arg(
        cls,
        value: str,
    ) -> LoadImageSpec:
        """解析 PATH[:ADDR] 形式的单个映像装载项."""
        if "," in value:
            raise argparse.ArgumentTypeError(f"只支持单个映像装载项: {value}")
        parts = value.rsplit(":", 1)
        if len(parts) == 1:
            if not parts[0]:
                raise argparse.ArgumentTypeError("映像路径不能为空")
            return LoadImageSpec(parts[0])
        path, raw_addr = parts
        if not path:
            raise argparse.ArgumentTypeError(f"映像路径不能为空: {value}")
        try:
            addr = int(raw_addr, 0)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(
                f"映像加载地址非法: {value}"
            ) from exc
        if addr < 0:
            raise argparse.ArgumentTypeError(f"映像加载地址不能为负: {value}")
        return LoadImageSpec(path, addr)

    @classmethod
    def parse_preload_arg(
        cls,
        value: str,
    ) -> tuple[PreloadSpec, ...]:
        """解析预加载请求.

        文法::

            preload ::= item (',' item)*
            item    ::= PATH ':' ADDR (':' SIZE)?
        """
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

    @classmethod
    def build(cls) -> argparse.ArgumentParser:
        """构建命令行参数解析器."""
        p = build_parser(
            description="RISC-V Interactive Debugger (rvdbg)",
            epilog="Examples:\n"
            "  %(prog)s firmware.bin\n"
            "  %(prog)s firmware.elf --entry-symbol main\n"
            "  %(prog)s app.elf --preload crt0.bin:0x87fe0000 "
            "--entry-symbol main\n"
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
            help="程序计数器: 每个 hart 的开始执行地址",
        )
        p.add_argument(
            "--ram-base",
            type=lambda x: int(x, 0),
            default=None,
            help="物理内存基址, 支持十进制与 0x 前缀十六进制",
        )
        p.add_argument(
            "--rom-base",
            type=lambda x: int(x, 0),
            default=None,
            help="引导只读存储器基址, 支持十进制与 0x 前缀十六进制",
        )
        p.add_argument(
            "--rom-size",
            type=lambda x: int(x, 0),
            default=None,
            help="引导只读存储器大小, 支持十进制与 0x 前缀十六进制",
        )
        p.add_argument(
            "--fdt-addr",
            type=lambda x: int(x, 0) if x else None,
            default=-1,
            nargs="?",
            const=-1,
            help="设备树加载地址",
        )
        fdt_source = p.add_mutually_exclusive_group()
        fdt_source.add_argument(
            "--fdt-file",
            type=cls.parse_fdt_file_arg,
            default=None,
            metavar="PATH[:ADDR]",
            help="加载预编译 DTB 文件",
        )
        fdt_source.add_argument(
            "--chip-dts",
            type=str,
            default=None,
            metavar="PATH",
            help=(
                "按芯片的 DTS 描述装配平台, 并把同一棵树的 blob 交给受调试程序"
            ),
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
            "--need-reserved-memory",
            type=cls.parse_reserved_mem_arg,
            action=AppendReservedMem,
            default=None,
            metavar="RESERVED",
            help=(
                "声明本次启动所需的保留内存区间, 可重复或以逗号分隔; "
                "给出时取代平台默认的固件区与飞地内存池. "
                "--need-reserved-memory[=]item (',' item)*; "
                f"{cls.RESERVED_MEM_GRAMMAR}"
            ),
        )
        p.add_argument(
            "--ram-size",
            type=str,
            default=None,
            help="RAM 大小, 支持 128M、123 MiB、4GB 与 0x08000000 等写法。"
            "无单位时按字节计",
        )
        add_log_level(p)
        p.add_argument(
            "--preload",
            type=cls.parse_preload_arg,
            action=AppendPreload,
            default=[],
            metavar="PRELOAD",
            help=(
                "可重复统计预加载载荷路径、加载地址与占用字节数."
                "--preload[=]item (',' item)*; "
                "item ::= PATH ':' ADDR (':' SIZE)?;"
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
            type=cls.parse_load_image_arg,
            default=None,
            metavar="PATH[:ADDR]",
            help="内核 Image 二进制文件及可选加载地址",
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
            type=cls.parse_load_image_arg,
            default=None,
            metavar="PATH[:ADDR]",
            help="initramfs 文件及可选加载地址, 并写入 DTB /chosen",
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


__all__ = [
    "AppendPreload",
    "AppendReservedMem",
    "ArgParserBuilder",
    "LoadImageSpec",
]
