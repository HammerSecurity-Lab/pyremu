#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""宿主按键序列的转换."""

import os
import threading

import pytest

from pyremu.peripheral.uart import UART
from pyremu.termio import TerminalIO, translate_host_keys


class TestTermioHostKeys:
    """宿主终端的 Home、End 与 Ctrl 加方向键的编码改写.

    宿主终端按下这些键时给出 xterm 系列的多种编码, 受调试程序终端的 terminfo
    只认其中一种; 修复前这些编码原样进入受调试程序, 按键没有任何作用.
    """

    def test_home_variants(self):
        for seq in (b"\x1b[H", b"\x1bOH", b"\x1b[1~", b"\x1b[7~"):
            assert translate_host_keys(seq) == b"\x1bOH"

    def test_end_variants(self):
        for seq in (b"\x1b[F", b"\x1bOF", b"\x1b[4~", b"\x1b[8~"):
            assert translate_host_keys(seq) == b"\x1bOF"

    @pytest.mark.parametrize(
        "inp, exp",
        [
            (b"\x1b[1;5D", b"\x1bb"),
            (b"\x1b[5D", b"\x1bb"),
            (b"\x1bOd", b"\x1bb"),
            # 分隔
            (b"\x1b[1;5C", b"\x1bf"),
            (b"\x1b[5C", b"\x1bf"),
            (b"\x1bOc", b"\x1bf"),
            # 分隔
            (b"\x1b[1;5A", b"\x1bOA"),
            (b"\x1b[5A", b"\x1bOA"),
            # 分隔
            (b"\x1b[1;5B", b"\x1bOB"),
            (b"\x1b[5B", b"\x1bOB"),
        ],
    )
    def test_ctrl_arrows(self, inp: bytes, exp: bytes):
        assert translate_host_keys(inp) == exp

    def test_other_sequences_unchanged(self):
        for seq in (b"\x1b[A", b"\x1b[1;2D", b"\x1b[3~", b"\x1b", b"hello"):
            assert translate_host_keys(seq) == seq

    def test_mixed_text(self):
        data = b"ab\x1b[Hcd\x1b[1;5D"
        assert translate_host_keys(data) == b"ab\x1bOHcd\x1bb"

    def test_preload_translates_stdin(self):
        """Python 回退路径读入的按键同样改写后才进入 UART."""
        read_fd, write_fd = os.pipe()
        os.write(write_fd, b"\x1b[1;5D")
        uart = UART()
        termio = TerminalIO(uart, threading.Event(), stdio_fds=(read_fd, -1))
        try:
            assert termio._fallback._read_chunk()
            assert termio.drain_rx() is True
            assert bytes(uart._rx_fifo) == b"\x1bb"
        finally:
            os.close(read_fd)
            os.close(write_fd)
