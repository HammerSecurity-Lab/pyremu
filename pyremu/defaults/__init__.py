#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""可被调用方覆盖的默认值.

默认值集中存放在仓库根目录的 ``assets/toml/defaults.toml``.
构建wheels时由 setuptools按package-data复制为普通文件.
从源码运行时读取仓库根目录的文件, 安装后读取
包内副本, 两处内容始终一致. 固定不变的寄存器偏移与位域见各功能包的 consts.py.
"""

from __future__ import annotations

from pathlib import Path
import tomllib
from typing import Any

# 本文件位于 pyremu/defaults 之下, 三级父目录即仓库根目录.
REPO_ROOT = Path(__file__).resolve().parents[2]
REPO_ASSET = REPO_ROOT / "assets" / "toml" / "defaults.toml"
PACKAGE_ASSET = Path(__file__).resolve().parent / "defaults.toml"
DEFAULTS_ASSET = REPO_ASSET if REPO_ASSET.is_file() else PACKAGE_ASSET


def load_defaults() -> dict[str, Any]:
    """读取默认值表."""
    with DEFAULTS_ASSET.open("rb") as fh:
        return tomllib.load(fh)


DEFAULTS = load_defaults()

__all__ = [
    "DEFAULTS",
    "DEFAULTS_ASSET",
    "PACKAGE_ASSET",
    "REPO_ASSET",
    "REPO_ROOT",
    "load_defaults",
]
