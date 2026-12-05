#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""本地调试模式: 命令直接访问同进程内的 ``Emulator``."""

from pyremu.debug.local.backend import LocalBackend

__all__ = ["LocalBackend"]
