#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""BinsInfoOps — bins-info: 已装入模拟器的各映像所占的物理地址范围."""

from __future__ import annotations

from rich.table import Table
from rich.text import Text

from pyremu.debug.attrs import SharedAttrs
from pyremu.preload import list_images
from pyremu.utils.str_aux import fmt_display_name, fmt_size

BINS_USAGE = "用法: bins-info"


class BinsInfoOps(SharedAttrs):
    """列出装入模拟器的映像及其物理区间.

    条目由各装载入口登记: 固件、预加载载荷、内核、initramfs 与设备树文件.
    未装入的类别不出现在表中.
    """

    def cmd_bins_info(self, rest: str) -> None:
        if rest.strip():
            self._warn(BINS_USAGE)
            return
        self._print_ram_caption()
        images = list_images(self._emu)
        if not images:
            self._console.print(Text("没有已登记的映像", style="dim"))
            return

        tbl = Table(title="已装入映像的物理地址范围", border_style="blue")
        tbl.add_column("映像", style="cyan", justify="center", no_wrap=True)
        tbl.add_column("参数", justify="center", no_wrap=True)
        tbl.add_column("起始", justify="center", no_wrap=True)
        tbl.add_column("结束", justify="center", no_wrap=True)
        tbl.add_column("大小", justify="center")
        tbl.add_column("路径", justify="center")
        for image in images:
            tbl.add_row(
                Text(image.kind.label),
                Text(image.kind.option),
                Text(f"0x{image.start:016x}"),
                Text(f"0x{image.end:016x}"),
                Text(fmt_size(image.size), justify="center"),
                Text(fmt_display_name(image.path)),
            )
        self._console.print(tbl)
        self._console.print(
            Text("区间按 [起始, 结束) 计; 结束为不包含的上界", style="dim")
        )

    def _print_ram_caption(self) -> None:
        bus = self._emu.bus
        self._console.print(
            Text(
                f"RAM 0x{bus.ram_base:016x} .. "
                f"0x{bus.ram_base + bus.ram_size:016x} "
                f"({fmt_size(bus.ram_size)})",
                style="dim",
            )
        )
