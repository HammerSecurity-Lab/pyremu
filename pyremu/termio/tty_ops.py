#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
"""终端属性与标准输出写入."""

from __future__ import annotations

from contextlib import suppress
import os
import sys
import termios


class TtyOps:
    """进入与退出逐字节转发模式, 以及控制台回显."""

    @staticmethod
    def _write_stdout(text: str) -> None:
        """控制台回显: 写入标准输出并立即刷新."""
        sys.stdout.write(text)
        sys.stdout.flush()

    def _enter_raw_mode(self) -> None:
        """进入运行模式前把 stdin 设为逐字节转发.

        关闭 ECHO、ICANON、IEXTEN 与 ISIG, 保留 ICRNL 使受调试程序的控制台
        接受 \\r 作为行终止, 关闭 IXON 使 Ctrl+Q 与 Ctrl+S 原样转发.
        非终端输入不设置属性.
        """
        if not os.isatty(self._stdin_fd):
            return
        self._saved_term_attrs = termios.tcgetattr(self._stdin_fd)
        attrs = termios.tcgetattr(self._stdin_fd)
        attrs[0] = (
            attrs[0]
            & ~(
                termios.IGNBRK
                | termios.BRKINT
                | termios.PARMRK
                | termios.ISTRIP
                | termios.INLCR
                | termios.IGNCR
                | termios.IXON
            )
        ) | termios.ICRNL
        attrs[3] &= ~(
            termios.ECHO
            | termios.ECHONL
            | termios.ICANON
            | termios.IEXTEN
            | termios.ISIG
        )
        attrs[2] = (attrs[2] & ~termios.CSIZE) | termios.CS8
        attrs[2] &= ~termios.PARENB
        attrs[6][termios.VMIN] = 1
        attrs[6][termios.VTIME] = 0
        termios.tcsetattr(self._stdin_fd, termios.TCSANOW, attrs)

    def _exit_raw_mode(self) -> None:
        """恢复进入运行模式前的终端属性."""
        if self._saved_term_attrs is None:
            return
        with suppress(OSError, termios.error):
            termios.tcsetattr(
                self._stdin_fd, termios.TCSANOW, self._saved_term_attrs
            )
        self._saved_term_attrs = None
