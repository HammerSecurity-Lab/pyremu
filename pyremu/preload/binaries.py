#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""已加载二进制的类别、条目与固件区间计算."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from pyremu.basic_types import IntPair
from pyremu.utils.parse_bin import FirmwareImage

ImageKinds = tuple["ImageKind", ...]


ImageKey = tuple["ImageKind", int]


class ImageKind(Enum):
    """命令行映像的角色.

    取值依次为显示名与对应命令行参数.
    """

    FIRMWARE = ("firmware", "firmware")
    PRELOAD = ("zsbl", "--preload")
    KERNEL = ("kernel image", "--kernel")
    INITRD = ("initramfs", "--initrd")
    FDT = ("fdt", "--fdt-file")

    @property
    def label(self) -> str:
        return self.value[0]

    @property
    def option(self) -> str:
        return self.value[1]


@dataclass(frozen=True)
class LoadedImage:
    """装入模拟器的一个映像.

    *start* 为装入后的物理起始地址, *size* 为装入的字节数.
    """

    kind: ImageKind
    path: str
    start: int
    size: int

    @property
    def end(self) -> int:
        return self.start + self.size


def firmware_span(
    image: FirmwareImage,
    load_offset: int,
) -> IntPair:
    """固件装入后的物理区间; 映像没有段时取入口地址处的空区间."""
    if not image.segments:
        start = image.entry_point + load_offset
        return start, start
    start = min(seg.vaddr for seg in image.segments) + load_offset
    end = max(seg.vaddr + seg.memsz for seg in image.segments) + load_offset
    return start, end
