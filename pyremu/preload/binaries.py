#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""已加载二进制的登记与查询.

各装载入口各自登记本次装入的映像, 调试器只经 ``list_images()`` 取汇总结果.
登记表按模拟器实例隔离, 同一进程内的多个模拟器互不影响.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING
from weakref import WeakKeyDictionary

from pyremu.utils.parse_bin import FirmwareImage

if TYPE_CHECKING:
    from pyremu.emulator import Emulator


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


_REGISTRY: WeakKeyDictionary[
    Emulator, dict[tuple[ImageKind, int], LoadedImage]
] = WeakKeyDictionary()


def register_image(
    emu: Emulator,
    kind: ImageKind,
    path: str,
    start: int,
    size: int,
) -> None:
    """登记一个已装入的映像.

    以类别与物理起始地址作为键; 同一位置再次登记时覆盖旧条目, 同一类别的
    不同位置可以共存, 因而支持多个预加载载荷.
    """
    _REGISTRY.setdefault(emu, {})[(kind, start)] = LoadedImage(
        kind, path, start, size
    )


def get_image(
    emu: Emulator,
    kind: ImageKind,
) -> LoadedImage | None:
    """取指定类别中物理起始地址最低的映像; 未登记时返回 None."""
    images = list_images_of_kind(emu, kind)
    return images[0] if images else None


def list_images_of_kind(
    emu: Emulator,
    kind: ImageKind,
) -> list[LoadedImage]:
    """按物理起始地址列出指定类别的全部映像."""
    images = [
        image
        for (image_kind, _), image in _REGISTRY.get(emu, {}).items()
        if image_kind is kind
    ]
    return sorted(images, key=lambda image: image.start)


def list_images(emu: Emulator) -> list[LoadedImage]:
    """按物理起始地址列出全部已装入映像."""
    images = _REGISTRY.get(emu, {}).values()
    return sorted(images, key=lambda image: (image.start, image.end))


def clear_images(emu: Emulator) -> None:
    """清除该模拟器的登记表."""
    _REGISTRY.pop(emu, None)


def firmware_span(
    image: FirmwareImage,
    load_offset: int,
) -> tuple[int, int]:
    """固件装入后的物理区间; 映像没有段时取入口地址处的空区间."""
    if not image.segments:
        start = image.entry_point + load_offset
        return start, start
    start = min(seg.vaddr for seg in image.segments) + load_offset
    end = max(seg.vaddr + seg.memsz for seg in image.segments) + load_offset
    return start, end
