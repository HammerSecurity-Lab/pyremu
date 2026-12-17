#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""FFI 结构与其后备缓冲区的持有关系."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(slots=True)
class FfiParts:
    """一个 FFI 结构与它指向的 ctypes 缓冲区.

    FFI 结构内只存裸地址, 缓冲区由本对象的 buffers 持有, 存活至 run_parallel
    返回; 缺少该引用时引擎会读到已释放的内存.
    """

    ctx: Any
    buffers: tuple[Any, ...] = ()
    is_present: bool = True
    # 设备登记项的内容: 类别与 MMIO 基址.
    kind: int = 0
    base: int = 0


@dataclass(slots=True)
class DeviceParts:
    """设备分组的编组产物: 设备上下文与按登记顺序排列的各设备."""

    ctx: Any  # FfiDevicesCtx
    parts: tuple[FfiParts, ...]
    # 窗口表与窗口数组, 存活至本次调用返回
    holds: tuple[Any, ...] = ()

    def find(self, kind: int) -> FfiParts | None:
        """按设备类别取已登记的一项."""
        for part in self.parts:
            if part.is_present and part.kind == kind:
                return part
        return None
