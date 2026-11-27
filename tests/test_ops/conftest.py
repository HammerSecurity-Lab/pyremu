#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
"""tests/test_native 共用的夹具."""

from __future__ import annotations

from unittest import mock

import pytest


@pytest.fixture
def no_native():
    """关闭加速执行, 使指令执行走纯 Python 路径.

    后端选择由 ``pyremu.lib.loaded_lib()`` 给出, 该函数每次调用都读模块级
    ``_lib``; 把该变量置空即退回纯 Python 实现, 无须卸载动态库.
    """
    with mock.patch("pyremu.lib._lib", None):
        yield None


@pytest.fixture
def pure_python():
    """使 pyremu.lib 的各个入口走纯 Python 回退分支。"""
    with mock.patch("pyremu.lib._lib", None):
        yield
