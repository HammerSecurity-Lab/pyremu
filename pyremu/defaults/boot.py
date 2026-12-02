#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""内核命令行参数.

取值来自 assets/toml/defaults.toml, 调用方可经命令行参数覆盖.
"""

from pyremu.defaults import DEFAULTS


def _command_line(
    section: str,
) -> str:
    """把控制台参数与该场景的其余参数拼成一条命令行."""
    boot = DEFAULTS["boot"]
    return " ".join((boot["console"], *boot[section]["args"]))


# 控制台参数: SBI 早期控制台与串口控制台.
CONSOLE_BOOTARGS = DEFAULTS["boot"]["console"]

# 未给出 bootargs 时从 initramfs 启动的默认命令行.
DEFAULT_INITRAMFS_BOOTARGS = _command_line("initramfs")

# 未给出 bootargs 且启用 virtio-blk 时从磁盘镜像启动的默认命令行.
DEFAULT_ROOTFS_BOOTARGS = _command_line("rootfs")

__all__ = [
    "CONSOLE_BOOTARGS",
    "DEFAULT_INITRAMFS_BOOTARGS",
    "DEFAULT_ROOTFS_BOOTARGS",
]
