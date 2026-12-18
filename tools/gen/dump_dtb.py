#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成平台设备树 DTB。

用指定平台预设构造 Emulator, 调用 build_default_dtb() 得到完整 DTB blob,
写入输出路径 (默认 build/emu.dtb)。配合根 makefile 的 `dtb` 目标: 先生成
DTB, 再用 `dtc -I dtb -O dts` 还原为人类可读的 DTS。

本脚本由 makefile 以 `uv run python tools/gen/dump_dtb.py` 的方式调用。
"""

import argparse
from pathlib import Path
import sys

from pyremu import configs_gen
from pyremu.emulator import Emulator
from pyremu.platform import PlatformConfig
from pyremu.utils.math import align_up
from pyremu.utils.type_aux.string import parse_size

MIB = 1 << 20


def ram_size_covering_reserved(cfg: PlatformConfig) -> int:
    """给出能容纳全部保留内存区间的主存大小, 以 MiB 向上取整.

    保留区间经设备树交给受调试程序; 主存容不下时 build_default_dtb 报错退出.
    取值与 mk/memory-defs.mk 的 EMU_RAM_MB 相同, 即 make emu 传给
    模拟器的主存大小.
    """
    end = cfg.ram_base + cfg.ram_size
    for base, size in cfg.reserved_memory_ranges:
        if size and base + size > end:
            end = base + size
    return align_up(end - cfg.ram_base, MIB)


def apply_ram_size(cfg: PlatformConfig, ram: str | None) -> None:
    """设定设备树描述的主存大小.

    显式给出 *ram* 时取其值, 保留区间越界由 build_default_dtb 报错. 未给出时
    取预设值与保留区间上界中的较大者.

    mk/ 生成的保留区间以 configs_gen.RAM_BASE 为基准; 预设的主存基址与之不同
    时这些区间不属于该平台, 保持预设的主存大小.
    """
    if ram is not None:
        cfg.ram_size = parse_size(ram)
        return
    if cfg.ram_base != configs_gen.RAM_BASE:
        return
    cfg.ram_size = max(cfg.ram_size, ram_size_covering_reserved(cfg))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="生成平台设备树 DTB 并落盘")
    parser.add_argument(
        "out",
        nargs="?",
        default="build/emu.dtb",
        help="输出 DTB 路径 (默认 build/emu.dtb)",
    )
    parser.add_argument(
        "--preset",
        default="basic_machine",
        help="平台预设名 (basic_machine / sifive_u54 / minimal)",
    )
    parser.add_argument(
        "--ram",
        default=None,
        help="设备树描述的主存大小, 如 2G; 默认取覆盖保留内存区间的取值",
    )
    args = parser.parse_args()

    factory = getattr(PlatformConfig, args.preset, None)
    if factory is None or not callable(factory):
        parser.error(f"未知平台预设: {args.preset}")
        sys.exit(1)

    cfg = factory()
    apply_ram_size(cfg, args.ram)
    emu = Emulator(cfg)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    blob = emu.build_default_dtb()
    out.write_bytes(blob)
    print(f"  主存: 0x{cfg.ram_base:x} - 0x{cfg.ram_base + cfg.ram_size:x}")
    print(f"  -> {out} ({len(blob)} bytes)")
