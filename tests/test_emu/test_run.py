#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""连续执行的超时与平台时钟源."""

import time

import pytest

from pyremu.emulator import Emulator, TimeoutError
from pyremu.platform import PlatformConfig


class TestRunTimeout:
    """run() 的超时."""

    def test_timeout_raises_timeouterror(self):
        """非零 timeout 超时时抛出 TimeoutError."""
        emu = Emulator(
            harts_num=1,
            prog_cnt=0x1000,
            ram_base=0,
            ram_size=64 * 1024,
        )
        # nop @0x1000 与 jal x0,-4 @0x1004 构成死循环, 跳回 0x1000,
        # 依赖时钟源超时终止执行.
        # 不能用 jal x0,0 (跳自身): 停滞检测会将其误判为 trap 循环而提前 halt.
        emu.load_code(0x1000, b"\x13\x00\x00\x00\x6f\xf0\xdf\xff")
        with pytest.raises(TimeoutError) as exc_info:
            emu.run(timeout=0.01, yield_every=1000)
        err = exc_info.value
        assert "超时" in str(err)

    def test_timeout_zero_disables(self):
        """timeout 取 0 表示禁用超时, 执行到断点而不抛 TimeoutError.

        回归: 判定写成 ``time.monotonic() < _timeout_deadline`` 时, 禁用超时的
        截止时刻 0 会让第一次检查即判定超时.
        """
        emu = Emulator(
            harts_num=1,
            prog_cnt=0x1000,
            ram_base=0,
            ram_size=64 * 1024,
        )
        emu.load_code(0x1000, b"\x13\x00\x00\x00" * 5)
        emu._bp_addrs = [0x1000 + 4 * 5]
        emu.run(timeout=0)
        assert emu.harts[0].pc == 0x1000 + 4 * 5

    def test_run_returns_int(self):
        """run() 返回执行的周期数 (int)."""
        emu = Emulator(
            harts_num=1,
            prog_cnt=0x1000,
            ram_base=0,
            ram_size=64 * 1024,
        )
        emu.load_code(0x1000, b"\x13\x00\x00\x00" * 5)
        # 断点终止连续执行, 使 run() 确定性返回.
        emu._bp_addrs = [0x1000 + 4 * 5]
        cycles = emu.run(timeout=0)
        assert isinstance(cycles, int)

    def test_yield_every_zero_runs_full(self):
        """yield_every=0 时 run() 不限速执行到断点."""
        emu = Emulator(
            harts_num=1,
            prog_cnt=0x1000,
            ram_base=0,
            ram_size=0x2000,
        )
        emu.load_code(0x1000, b"\x13\x00\x00\x00" * 5)
        emu._bp_addrs = [0x1000 + 4 * 5]
        cycles = emu.run(timeout=0, yield_every=0)
        assert isinstance(cycles, int)


class TestPlatformConfigTimebase:
    """平台配置的时钟源频率下限: 低于 1000 Hz 时 1 ms 内不足一个计数."""

    def test_below_one_khz_rejected(self):
        with pytest.raises(AssertionError):
            PlatformConfig(timebase_freq=999)

    def test_one_khz_accepted(self):
        assert PlatformConfig(timebase_freq=1_000).timebase_freq == 1_000

    def test_watchdog_timeout_not_disabled_at_deadline(self):
        """截止时刻已过或剩余不足 1 纳秒时, 看门狗超时不得为 0.

        回归: 未设置超时与截止时刻已过都给出 0, 加速执行引擎会把 0 当作禁用
        超时, 导致端点 worker 超过轮次期限后无法返回且无法响应停止请求.
        """
        emu = Emulator(
            harts_num=1,
            prog_cnt=0x1000,
            ram_base=0,
            ram_size=64 * 1024,
        )
        emu._exec.timeout_deadline = time.monotonic() - 1.0
        assert emu._watchdog_timeout_ns() > 0
        emu._exec.timeout_deadline = time.monotonic() + 1e-12
        assert emu._watchdog_timeout_ns() > 0
        emu._exec.timeout_deadline = 0.0
        assert emu._watchdog_timeout_ns() == 0
