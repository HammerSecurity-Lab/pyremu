#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""示例: 测量一次完整的 Linux 启动到 zsh 的宿主开销与指令吞吐.

按调试器的命令行参数装配平台、OpenSBI 固件、内核与磁盘, 连续执行到 shell
提示符出现之后停止, 打印测量结果.

前置条件: 已构建 OpenSBI 固件、内核与根文件系统, 与调试器启动该组合时相同.

运行:
    PYTHONPATH=. uv run python ex./demo_profile.py
"""

from pyremu.debug.cli import build_debugger
from tools.perf_profile import measure, ProfileConfig

# 与调试器启动 Linux 到 zsh 相同的参数.
DEBUGGER_ARGS = [
    "--ram-base=0x80000000",
    "--ram=3G",
    "--rom-base=0x40000000",
    "--rom-size=0x20000",
    "--preload=build/firm-bin/kei.sav",
    "--preload-addr=0x40000000",
    "--kernel=bsp/linux/arch/riscv/boot/Image",
    "--fdt=-1",
    "--disk=bsp/setup-rootfs/debootstrap/riscv-sd.ext4",
    "--bootargs=earlycon=sbi console=ttySIF0 irqaffinity=0"
    " root=/dev/vda rw TERM=xterm-256color init=/bin/zsh",
    "--harts=3",
    "build/elf/custom_opensbi_fw_jump.elf",
]

# 启动到 shell 提示符约需 20 秒; 该窗口覆盖完整启动过程.
BOOT_SECONDS = 30.0


def main() -> int:
    dbg, emu = build_debugger(DEBUGGER_ARGS)
    config = ProfileConfig(out_dir="build/perf", label="linux-to-zsh")
    with measure(emu, config) as profiler:
        dbg.cmd_continue(timeout=BOOT_SECONDS)
        print(profiler.report())
        print(f"完整汇总将在退出后写入 {config.out_dir}/summary.txt")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
