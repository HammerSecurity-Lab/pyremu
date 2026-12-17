#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""预加载注入与已加载二进制类型.

``preloader.py`` 把外部载荷写入 RAM 并返回入口地址.
已加载映像的登记与查询由 LoadOps 提供.
"""

from pyremu.preload.binaries import firmware_span, ImageKind, LoadedImage
from pyremu.preload.preloader import Preloader, PreloadSpec

__all__ = [
    "ImageKind",
    "LoadedImage",
    "PreloadSpec",
    "Preloader",
    "firmware_span",
]
