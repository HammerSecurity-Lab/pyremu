#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
"""UART 控制台输出变换与终端显示层集成."""

from __future__ import annotations

import os
import threading

import pytest

from pyremu.peripheral.uart import UART
from pyremu.termio import bridge
from pyremu.termio.bridge import TerminalIO

TXDATA = 0x00


@pytest.fixture
def termio_case(monkeypatch: pytest.MonkeyPatch):
    stdin_r, stdin_w = os.pipe()
    stdout_r, stdout_w = os.pipe()
    uart = UART(base=0x1000_0000)
    uart._stdout_fd = stdout_w
    termio = TerminalIO(
        uart,
        threading.Event(),
        stdio_fds=(stdin_r, stdout_w),
    )
    monkeypatch.setattr(bridge, "termio_available", lambda: False)
    try:
        yield termio, uart, stdout_r
    finally:
        termio.stop()
        for fd in (stdin_r, stdin_w, stdout_r, stdout_w):
            os.close(fd)


def test_uart_tx_transform_only_affects_console_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    written: list[bytes] = []

    def _write(_fd: int, data) -> int:
        written.append(bytes(data))
        return len(data)

    monkeypatch.setattr("pyremu.peripheral.uart.device.os.write", _write)
    uart = UART(base=0x1000_0000)
    uart.set_tx_transform(bytes.upper)
    for byte in b"abc":
        uart.write(TXDATA, bytes((byte,)))
    assert b"".join(written) == b"ABC"
    assert bytes(uart.tx_data()) == b"abc"

    uart.set_tx_transform(None)
    written.clear()
    uart.write(TXDATA, b"d")
    assert b"".join(written) == b"d"


def test_uart_tx_transform_keeps_hart_log_unmodified(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _write(_fd: int, data) -> int:
        return len(data)

    monkeypatch.setattr("pyremu.peripheral.uart.device.os.write", _write)
    uart = UART(base=0x1000_0000)
    uart.set_hart_log_dir(str(tmp_path))
    uart.set_tx_transform(bytes.upper)
    uart.note_writer(0)
    for byte in b"abc":
        uart.write(TXDATA, bytes((byte,)))
    uart.close_logs()
    assert (tmp_path / "hart0.log").read_text() == "abc"


def _read_pipe(fd: int) -> bytes:
    os.set_blocking(fd, False)
    chunks: list[bytes] = []
    while True:
        try:
            chunk = os.read(fd, 65536)
        except BlockingIOError:
            break
        if not chunk:
            break
        chunks.append(chunk)
    return b"".join(chunks)


def test_terminal_io_starts_display_on_tty(
    monkeypatch: pytest.MonkeyPatch,
    termio_case,
) -> None:
    termio, uart, stdout_r = termio_case
    monkeypatch.setattr(
        os,
        "get_terminal_size",
        lambda _fd: os.terminal_size((120, 40)),
    )
    assert termio.start_fallback()
    assert termio._display is not None
    for byte in b"a" * 80 + b"b":
        uart.write(TXDATA, bytes((byte,)))
    termio.stop()
    output = _read_pipe(stdout_r)
    assert b"\x1b[?1049h" not in output
    assert b"\x1bD" in output
    assert b"a" * 80 in output
    assert b"\x1b[?1049l" not in output


def test_terminal_io_skips_display_without_terminal_size(
    monkeypatch: pytest.MonkeyPatch,
    termio_case,
) -> None:
    termio, _uart, stdout_r = termio_case

    def _no_terminal_size(_fd: int) -> os.terminal_size:
        raise OSError

    monkeypatch.setattr(os, "get_terminal_size", _no_terminal_size)
    assert termio.start_fallback()
    assert termio._display is None
    termio.stop()
    assert _read_pipe(stdout_r) == b""


def test_terminal_io_refreshes_display_on_host_resize(
    monkeypatch: pytest.MonkeyPatch,
    termio_case,
) -> None:
    termio, _uart, stdout_r = termio_case
    size = {"value": os.terminal_size((120, 40))}
    monkeypatch.setattr(
        os,
        "get_terminal_size",
        lambda _fd: size["value"],
    )
    assert termio.start_fallback()
    _read_pipe(stdout_r)
    size["value"] = os.terminal_size((60, 20))
    termio._refresh_terminal_size()
    output = _read_pipe(stdout_r)
    assert b"\x1b[2J" in output
    termio.stop()
