#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""预加载注入与已加载二进制登记.

``preloader.py`` 把外部载荷写入 RAM 并返回入口地址.
``binaries.py`` 登记各装载入口装入的映像, 供调试器查询.
"""

from pyremu.preload.binaries import (
    clear_images,
    firmware_span,
    get_image,
    ImageKind,
    list_images,
    list_images_of_kind,
    LoadedImage,
    register_image,
)
from pyremu.preload.preloader import Preloader, PreloadSpec

__all__ = [
    "ImageKind",
    "LoadedImage",
    "PreloadSpec",
    "Preloader",
    "clear_images",
    "firmware_span",
    "get_image",
    "list_images",
    "list_images_of_kind",
    "register_image",
]
