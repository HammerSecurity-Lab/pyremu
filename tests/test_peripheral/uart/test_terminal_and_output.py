# SPDX-LICENSE-IDENTIFIER: MIT
"""UART 终端属性与输出路径测试."""

from __future__ import annotations

import os
import termios
import threading

import pytest

from pyremu.peripheral.consts import UART_TX_RETRY_LIMIT
from pyremu.peripheral.uart import UART
from pyremu.termio import bridge, TerminalIOError
from pyremu.termio.bridge import TerminalHooks, TerminalIO
from tests.test_peripheral.uart.helpers import make_uart, TXDATA


class TestTerminalAttributes:
    """终端会话的 stdout 回显与 raw 模式切换."""

    def test_write_stdout_writes_and_flushes(self, capsys):
        TerminalIO._write_stdout("abc")
        assert capsys.readouterr().out == "abc"

    def test_fallback_ctrl_q_stops_and_drops_rest(self):
        read_fd, write_fd = os.pipe()
        os.write(write_fd, b"ab\x11cd")
        stopped: list[int] = []
        termio = TerminalIO(
            UART(),
            threading.Event(),
            stdio_fds=(read_fd, -1),
            hooks=TerminalHooks(on_stop=lambda: stopped.append(1)),
        )
        try:
            assert termio._fallback._read_chunk()
            assert stopped == [1]
            assert termio._fallback._running is False
            assert bytes(termio.rx_buf[:2]) == b"ab"
        finally:
            os.close(read_fd)
            os.close(write_fd)

    def test_fallback_ctrl_q_invokes_bound_method(self):
        """绑定方法作为停止回调时经弱引用解析并调用."""
        read_fd, write_fd = os.pipe()
        os.write(write_fd, b"\x11")
        stopped: list[int] = []

        class _Stopper:
            def stop(self) -> None:
                stopped.append(1)

        stopper = _Stopper()
        termio = TerminalIO(
            UART(),
            threading.Event(),
            stdio_fds=(read_fd, -1),
            hooks=TerminalHooks(on_stop=stopper.stop),
        )
        try:
            assert termio._fallback._read_chunk() is False
            assert stopped == [1]
        finally:
            os.close(read_fd)
            os.close(write_fd)

    def test_raw_mode_sets_and_restores(self, monkeypatch):
        termio = TerminalIO(UART(), threading.Event(), stdio_fds=(0, 1))
        saved = [0, 0, 0, 0, 0, 0, {termios.VMIN: 0, termios.VTIME: 0}]
        applied: list = []
        monkeypatch.setattr(os, "isatty", lambda _fd: True)
        monkeypatch.setattr(
            termios,
            "tcgetattr",
            lambda _fd: [*saved[:6], dict(saved[6])],
        )
        monkeypatch.setattr(
            termios,
            "tcsetattr",
            lambda _fd, _when, attrs: applied.append(attrs),
        )

        termio._enter_raw_mode()
        assert termio._saved_term_attrs == saved
        raw = applied[-1]
        assert raw[3] & (termios.ECHO | termios.ICANON | termios.ISIG) == 0
        assert raw[0] & termios.ICRNL == termios.ICRNL
        assert raw[6][termios.VMIN] == 1
        assert raw[6][termios.VTIME] == 0

        termio._exit_raw_mode()
        assert applied[-1] == saved
        assert termio._saved_term_attrs is None


class TestTerminalStart:
    """原生终端后端与 Python 轮询后端的显式启动."""

    def test_native_unavailable_requires_explicit_fallback(self, monkeypatch):
        read_fd, write_fd = os.pipe()
        termio = TerminalIO(
            UART(),
            threading.Event(),
            stdio_fds=(read_fd, write_fd),
        )
        monkeypatch.setattr(bridge, "termio_available", lambda: False)
        try:
            assert termio.start() is False
            assert termio.start_error == "libtermio.so 不可用"
            assert termio.native_active is False
            assert termio._fallback.is_running is False

            assert termio.start_fallback() is True
            assert termio._fallback.is_running is True
        finally:
            termio.stop()
            os.close(read_fd)
            os.close(write_fd)

    def test_attach_failure_raises_and_restores_terminal(self, monkeypatch):
        read_fd, write_fd = os.pipe()
        termio = TerminalIO(
            UART(),
            threading.Event(),
            stdio_fds=(read_fd, write_fd),
        )
        monkeypatch.setattr(bridge, "termio_available", lambda: True)
        monkeypatch.setattr(bridge, "termio_attach", lambda _handle: -1)
        try:
            with pytest.raises(TerminalIOError):
                termio.start()
            assert termio.start_error == "terminal_io_attach 返回 -1"
            assert termio.native_active is False
            assert termio._fallback.is_running is False
            assert termio._saved_term_attrs is None
        finally:
            termio.stop()
            os.close(read_fd)
            os.close(write_fd)


def _write_bytes(uart: UART, text: str) -> None:
    """直接写 TXDATA, 不设 set_writer: UART 字节级自动即时输出."""
    for b in text.encode():
        uart.write(TXDATA, bytes([b]))


def _write_hart_log(uart: UART, hart_id: int, text: str) -> None:
    """直接写 hart 日志文件, 不经 UART 输出路径."""
    log_f = uart._hart_log_file(hart_id)
    if log_f is not None:
        log_f.write(text)


class TestPerHartLineBuffer:
    """UART 字节级即时输出: 每字节写 TXDATA 立即经 _tx_callback 输出.

    控制台输出为原始字节 (不加 ``[hart N]`` 前缀, 与 QEMU -nographic 一致);
    每 hart 输出分流通过 ``set_hart_log_dir()`` 提供的日志文件查看。
    """

    def test_output_byte_by_byte(self):
        sink: list[str] = []
        uart = make_uart(sink)
        _write_bytes(uart, "AAA\n")
        _write_bytes(uart, "BBB\n")
        out = "".join(sink)
        assert "AAA\n" in out
        assert "BBB\n" in out

    def test_raw_output_no_prefix(self):
        sink: list[str] = []
        uart = make_uart(sink)
        _write_bytes(uart, "hello\n")
        _write_bytes(uart, "world\n")
        out = "".join(sink)
        assert "[hart" not in out
        assert "hello\n" in out
        assert "world\n" in out

    def test_per_hart_log_files_isolate_output(self, tmp_path):
        sink: list[str] = []
        uart = make_uart(sink)
        uart.set_hart_log_dir(str(tmp_path))
        _write_bytes(uart, "a\n")
        _write_bytes(uart, "b\n")
        _write_hart_log(uart, 0, "a\n")
        _write_hart_log(uart, 0, "b\n")
        uart.close_logs()
        assert (tmp_path / "hart0.log").read_text() == "a\nb\n"
        out = "".join(sink)
        assert "[hart" not in out


class TestPerHartLogFiles:
    """set_hart_log_dir: 各 hart 输出另存 hart<N>.log
    (原始文本, 无 ANSI 标签)."""

    def test_writes_separate_files(self, tmp_path):
        sink: list[str] = []
        uart = make_uart(sink)
        uart.set_hart_log_dir(str(tmp_path))
        _write_hart_log(uart, 0, "hello from 0\n")
        _write_hart_log(uart, 1, "hello from 1\n")
        uart.close_logs()

        h0 = (tmp_path / "hart0.log").read_text()
        h1 = (tmp_path / "hart1.log").read_text()
        assert h0 == "hello from 0\n"
        assert h1 == "hello from 1\n"

    def test_log_file_has_no_ansi_tag(self, tmp_path):
        sink: list[str] = []
        uart = make_uart(sink)
        uart.set_hart_log_dir(str(tmp_path))
        _write_hart_log(uart, 0, "clean\n")
        uart.close_logs()
        h0 = (tmp_path / "hart0.log").read_text()
        assert "\033[" not in h0
        assert "[hart 0]" not in h0

    def test_dir_created_if_missing(self, tmp_path):
        sink: list[str] = []
        uart = make_uart(sink)
        target = tmp_path / "logs" / "sub"
        uart.set_hart_log_dir(str(target))
        _write_hart_log(uart, 3, "deep\n")
        uart.close_logs()
        assert (target / "hart3.log").read_text() == "deep\n"

    def test_disable_stops_file_output(self, tmp_path):
        sink: list[str] = []
        uart = make_uart(sink)
        uart.set_hart_log_dir(str(tmp_path))
        _write_hart_log(uart, 0, "one\n")
        uart.set_hart_log_dir(None)
        _write_hart_log(uart, 0, "two\n")  # 日志关闭, 不写文件
        _write_bytes(uart, "two\n")  # 但仍走控制台回调
        uart.close_logs()
        h0 = (tmp_path / "hart0.log").read_text()
        assert h0 == "one\n"
        assert "two" in "".join(sink)


class TestTxPendingQueue:
    """待发送队列的非阻塞提交、重试与丢弃计数."""

    def test_partial_write_retries_remainder(self, monkeypatch):
        """一次写只接受部分字节时, 剩余字节在同一轮内继续写出."""
        uart = UART(base=0x1000_0000)
        written: list[bytes] = []
        calls = {"n": 0}

        def _write(fd: int, data) -> int:
            calls["n"] += 1
            if calls["n"] == 1:
                written.append(bytes(data[:1]))
                return 1
            written.append(bytes(data))
            return len(data)

        monkeypatch.setattr("pyremu.peripheral.uart.device.os.write", _write)
        for byte in b"abc":
            uart.write(TXDATA, bytes([byte]))
        assert b"".join(written) == b"abc"
        assert uart.tx_dropped_bytes == 0

    def test_unwritable_keeps_bytes_until_next_flush(self, monkeypatch):
        """标准输出不可写时保留字节, 下一次提交时按原顺序写出."""
        uart = UART(base=0x1000_0000)
        state = {"writable": False, "written": []}

        def _write(fd: int, data) -> int:
            if not state["writable"]:
                raise BlockingIOError
            state["written"].append(bytes(data))
            return len(data)

        monkeypatch.setattr("pyremu.peripheral.uart.device.os.write", _write)
        for byte in b"hi":
            uart.write(TXDATA, bytes([byte]))
        assert uart.tx_dropped_bytes == 0
        state["writable"] = True
        uart.flush_tx_pending()
        assert b"".join(state["written"]) == b"hi"

    def test_drops_after_retry_limit_and_counts(self, monkeypatch):
        """连续不可写达到重试上限时丢弃剩余字节并计数."""
        uart = UART(base=0x1000_0000)

        def _write(fd: int, data) -> int:
            raise BlockingIOError

        monkeypatch.setattr("pyremu.peripheral.uart.device.os.write", _write)
        uart.write(TXDATA, b"X")
        for _ in range(UART_TX_RETRY_LIMIT - 1):
            uart.flush_tx_pending()
        assert uart.tx_dropped_bytes == len(b"X")


class TestConsoleEchoOwnership:
    """单一输出 owner: console_echo=False 时 _tx_callback 不触发,
    os.write 不受约束 (UART 始终自动输出)."""

    def test_echo_disabled_suppresses_callback_only(self):
        sink: list[str] = []
        uart = make_uart(sink)
        uart.set_console_echo(False)
        uart.write(TXDATA, b"h")  # _tx_callback 不触发, os.write 仍输出
        assert sink == []

    def test_echo_reenabled_restores_callback(self):
        sink: list[str] = []
        uart = make_uart(sink)
        uart.set_console_echo(False)
        uart.write(TXDATA, b"X")
        uart.set_console_echo(True)
        uart.write(TXDATA, b"Y")
        out = "".join(sink)
        assert "X" not in out
        assert "Y" in out

    def test_echo_disabled_still_writes_hart_logs(self, tmp_path):
        sink: list[str] = []
        uart = make_uart(sink)
        uart.set_hart_log_dir(str(tmp_path))
        uart.set_console_echo(False)
        _write_hart_log(uart, 2, "logged\n")
        uart.close_logs()
        assert (tmp_path / "hart2.log").read_text() == "logged\n"
        assert sink == []

    def test_callback_gated_by_console_echo(self):
        """_tx_callback 受 console_echo 约束: 关闭时不触发."""
        sink: list[str] = []
        uart = make_uart(sink)
        uart.set_console_echo(False)
        uart.write(TXDATA, b"X")
        assert sink == []
