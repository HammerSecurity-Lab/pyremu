#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""仓库内默认路径.

路径在 assets/toml/defaults.toml 中以仓库根目录为基准书写, 不依赖当前工作目录.
"""

from pyremu.defaults import DEFAULTS, REPO_ROOT

# 设备树未声明块设备时交给它的镜像.
DEFAULT_DISK_IMAGE = REPO_ROOT / DEFAULTS["paths"]["disk_image"]

__all__ = ["DEFAULT_DISK_IMAGE"]
