#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""符号调试测试共用的常量与替身."""

from __future__ import annotations

from pyremu.debug import sym
from pyremu.debug.sym import model
from pyremu.utils.parse_bin import FirmwareImage

RAM_BASE = 0x8000_0000
RAM_SIZE = 0x0004_0000
HOLE_ADDR = 0x9000_0000
SATP_SV39 = 8 << 60
KERNEL_VA = 0xFFFF_FFC0_0000_1000
USER_VA = 0x0000_0000_8000_1000
NON_CANONICAL_VA = 0x0000_0100_0000_0000
# 管理器把自身 .text 映射到的虚拟地址与部署的物理地址
MODULE_VA = 0xFFFF_FFE0_0000_0000
MODULE_PA = 0x8300_0000


def _fw_image(
    entry_point: int = 0x1000,
    symbols: dict | None = None,
    symbol_ranges: list | None = None,
    fmt: str = "elf",
    segments: list | None = None,
) -> FirmwareImage:
    return FirmwareImage(
        entry_point=entry_point,
        segments=list(segments or []),
        format=fmt,
        symbols=dict(symbols or {}),
        symbol_ranges=list(symbol_ranges or []),
    )


def _many_symbols(prefix: str, count: int) -> dict:
    """构造以 *prefix* 开头的 *count* 个符号, 地址自 0x1000 起递增."""
    return {f"{prefix}{i}": 0x1000 + 4 * i for i in range(count)}


class _FakeSymIndex:
    """按链接地址给出符号名的索引替身; 未登记的链接地址没有符号名."""

    def __init__(self, names: dict[int, str]) -> None:
        self._names = names

    def resolve_addr(self, link: int) -> str | None:
        return self._names.get(link)

    def close(self) -> None:
        pass


def _deployed_module(name: str) -> model.SymMod:
    """以物理地址部署的符号模块, 覆盖 [0x0, 0x2000) 且只登记链接地址 0x0."""
    return model.SymMod(
        file_name="sittim",
        path="/tmp/sittim",
        pa_base=MODULE_PA,
        va_base=None,
        cover_start=0x0,
        cover_end=0x2000,
        sym_count=1,
        is_verified=False,
        load_order=0,
        verify_epoch=0,
        index=_FakeSymIndex({0x0: name}),
    )


# 加载路径先核对文件是否存在, 再调用 parse_firmware; 后者由替身给出,
# 故此处只需要一个确实存在的路径.
EXISTING_PATH = sym.__file__


__all__ = [
    "EXISTING_PATH",
    "HOLE_ADDR",
    "KERNEL_VA",
    "MODULE_PA",
    "MODULE_VA",
    "NON_CANONICAL_VA",
    "RAM_BASE",
    "RAM_SIZE",
    "SATP_SV39",
    "USER_VA",
    "_FakeSymIndex",
    "_deployed_module",
    "_fw_image",
    "_many_symbols",
]
