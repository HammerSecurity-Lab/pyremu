#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""UART 控制台输出与每 hart 日志文件测试.

锁定:
- 标准输出只有一个写者: 引擎只写发送环形缓冲区, Python 的 UART 待发送队列
  非阻塞提交; 对端不可写时保留字节, 达到重试上限后丢弃并计数。
- 按 hart 的输出可定向到 <log_dir>/hart<N>.log, 与标准输出是否可写无关。
- TX 环形缓冲的日志消费者 tx_log_rd 与 termio 线程的读出索引 tx_drain
  相互独立, Python 不写 tx_drain。
"""

from __future__ import annotations

import os
from pathlib import Path
import select
import termios
import threading
import time

import pytest

from pyremu.emulator import Emulator
from pyremu.interrupt.plic import PLIC
from pyremu.lib import FfiUartCtx, native_available
from pyremu.peripheral.consts import (
    UART_IP_RXWM,
    UART_IP_TXWM,
    UART_REG_RXDATA,
    UART_RX_FIFO_SIZE,
    UART_TX_RETRY_LIMIT,
)
from pyremu.peripheral.uart import UART
from pyremu.termio.bridge import TerminalHooks, TerminalIO
from pyremu.termio.rings import RX_CAP, TX_CAP
from tests.conftest import make_test_emu

TXDATA = 0x00


def _make_uart(sink: list[str]) -> UART:
    return UART(base=0x1000_0000, tx_callback=sink.append)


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
        uart = _make_uart(sink)
        _write_bytes(uart, "AAA\n")
        _write_bytes(uart, "BBB\n")
        out = "".join(sink)
        assert "AAA\n" in out
        assert "BBB\n" in out

    def test_raw_output_no_prefix(self):
        sink: list[str] = []
        uart = _make_uart(sink)
        _write_bytes(uart, "hello\n")
        _write_bytes(uart, "world\n")
        out = "".join(sink)
        assert "[hart" not in out
        assert "hello\n" in out
        assert "world\n" in out

    def test_per_hart_log_files_isolate_output(self, tmp_path):
        sink: list[str] = []
        uart = _make_uart(sink)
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
        uart = _make_uart(sink)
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
        uart = _make_uart(sink)
        uart.set_hart_log_dir(str(tmp_path))
        _write_hart_log(uart, 0, "clean\n")
        uart.close_logs()
        h0 = (tmp_path / "hart0.log").read_text()
        assert "\033[" not in h0
        assert "[hart 0]" not in h0

    def test_dir_created_if_missing(self, tmp_path):
        sink: list[str] = []
        uart = _make_uart(sink)
        target = tmp_path / "logs" / "sub"
        uart.set_hart_log_dir(str(target))
        _write_hart_log(uart, 3, "deep\n")
        uart.close_logs()
        assert (target / "hart3.log").read_text() == "deep\n"

    def test_disable_stops_file_output(self, tmp_path):
        sink: list[str] = []
        uart = _make_uart(sink)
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
        uart = _make_uart(sink)
        uart.set_console_echo(False)
        uart.write(TXDATA, b"h")  # _tx_callback 不触发, os.write 仍输出
        assert sink == []

    def test_echo_reenabled_restores_callback(self):
        sink: list[str] = []
        uart = _make_uart(sink)
        uart.set_console_echo(False)
        uart.write(TXDATA, b"X")
        uart.set_console_echo(True)
        uart.write(TXDATA, b"Y")
        out = "".join(sink)
        assert "X" not in out
        assert "Y" in out

    def test_echo_disabled_still_writes_hart_logs(self, tmp_path):
        sink: list[str] = []
        uart = _make_uart(sink)
        uart.set_hart_log_dir(str(tmp_path))
        uart.set_console_echo(False)
        _write_hart_log(uart, 2, "logged\n")
        uart.close_logs()
        assert (tmp_path / "hart2.log").read_text() == "logged\n"
        assert sink == []

    def test_callback_gated_by_console_echo(self):
        """_tx_callback 受 console_echo 约束: 关闭时不触发."""
        sink: list[str] = []
        uart = _make_uart(sink)
        uart.set_console_echo(False)
        uart.write(TXDATA, b"X")
        assert sink == []


@pytest.mark.skipif(
    not native_available(),
    reason="native 加速库不可用, 跳过 native UART 分流测试",
)
class TestNativeUartPairRouting:
    """native ring buffer 的 (hart_id, byte) 二元组按 hart 分流至日志文件.

    锁定:
    - 每条目 [hid, byte], 日志归档直接从 ring buffer 写 _hart_log_file(hid).
    - 日志消费者持独立读索引 tx_log_rd; tx_drain 归 Rust termio 线程独占,
      Python 侧绝不写入 (修复前双写者竞争导致条目重放/丢失)。
    - 索引为单调 u32, 跨 u32 环绕与跨容量环绕时槽位定位均正确
      (修复前 range(drain, min(tx_wr, tx_cap)) 在 tx_wr 超过容量后失效)。
    """

    def _make_uart_emu(self, tmp_path) -> Emulator:
        emu = make_test_emu(harts_num=2, ram_size=8 * 1024 * 1024)
        if emu._termio is None:
            pytest.skip("TerminalIO not available (非交互式 TTY 环境)")
        uart = emu.peripherals.get("uart")
        assert uart is not None
        uart.set_hart_log_dir(str(tmp_path))
        return emu

    def _push_pair(self, emu: Emulator, hid: int, byte: int) -> None:
        termio = emu._termio
        if termio is None:
            pytest.skip("TerminalIO not available (非交互式环境)")
        ecap = TX_CAP // 2
        e = termio.tx_wr.value
        termio.tx_buf[2 * (e % ecap)] = hid
        termio.tx_buf[2 * (e % ecap) + 1] = byte
        termio.tx_wr.value = (e + 1) & 0xFFFF_FFFF

    def test_interleaved_pairs_routed_per_hart(self, tmp_path):
        emu = self._make_uart_emu(tmp_path)
        uart = emu.peripherals.get("uart")
        assert uart is not None
        # 交错推入: hart0 'H''I''\n', hart1 'Y''O''\n' 逐字节穿插
        seq = [
            (0, ord("H")),
            (1, ord("Y")),
            (0, ord("I")),
            (1, ord("O")),
            (0, ord("\n")),
            (1, ord("\n")),
        ]
        for hid, b in seq:
            self._push_pair(emu, hid, b)

        emu._native_flush_uart()
        uart.close_logs()

        assert (tmp_path / "hart0.log").read_text() == "HI\n"
        assert (tmp_path / "hart1.log").read_text() == "YO\n"

    def test_flush_advances_log_index_not_drain(self, tmp_path):
        """日志消费者只推进 tx_log_rd; tx_drain 归 termio 线程独占,
        Python 不碰."""
        emu = self._make_uart_emu(tmp_path)
        self._push_pair(emu, 0, ord("A"))
        self._push_pair(emu, 0, ord("\n"))
        termio = emu._termio
        assert termio is not None
        assert termio.tx_log_rd == 0
        emu._native_flush_uart()
        # 日志读索引追上写索引, 所有条目已归档
        assert termio.tx_log_rd == termio.tx_wr.value
        # tx_drain 不被 Python 写入, termio 线程未运行时保持 0
        assert termio.tx_drain.value == 0

    def test_log_drain_handles_u32_wraparound(self, tmp_path):
        """索引跨 u32 环绕: rd=0xFFFF_FFFE, wr=2, 则 4 个条目正确归档.

        修复前 range(drain, min(tx_wr, tx_cap)) 在此场景下为空区间, 条目全丢。
        """
        emu = self._make_uart_emu(tmp_path)
        termio = emu._termio
        assert termio is not None
        ecap = TX_CAP // 2
        start = 0xFFFF_FFFE
        termio._tx_log_rd = start
        termio.tx_wr.value = start
        for b in b"ok\n\n":
            self._push_pair(emu, 0, b)
        assert termio.tx_wr.value == 2  # 已跨 u32 环绕
        # 槽位按 % ecap 定位 (ecap 为 2 的幂, 整除 2^32, 环绕后仍连续)
        assert start % ecap == ecap - 2

        emu._native_flush_uart()
        assert emu.peripherals.get("uart") is not None
        emu.peripherals.get("uart").close_logs()
        assert (tmp_path / "hart0.log").read_text() == "ok\n\n"
        assert termio.tx_log_rd == 2

    def test_log_drain_skips_lapped_entries(self, tmp_path):
        """生产者超圈 (pending > ecap) 时跳到仍有效的最旧条目, 不重复整圈."""
        emu = self._make_uart_emu(tmp_path)
        termio = emu._termio
        assert termio is not None
        ecap = TX_CAP // 2
        # 伪造超圈: 写索引领先读索引 ecap + 4 个条目
        termio._tx_log_rd = 0
        termio.tx_wr.value = ecap + 4
        for i in range(4):
            termio.tx_buf[2 * i] = 0
            termio.tx_buf[2 * i + 1] = ord("a") + i
        emu._native_flush_uart()
        # 读索引应追平写索引 (只消费最后 ecap 个条目, 未卡死/未重复)
        assert termio.tx_log_rd == ecap + 4

    def test_drain_is_single_stdout_writer(self, tmp_path, monkeypatch):
        """native 模式下 Python 的待发送队列是唯一的标准输出写者.

        引擎侧 no_stdout 取 1, 只写发送环形缓冲区; drain_tx_logs 消费条目,
        记入 hart 日志并提交一次, 再次排空不得重复写出.
        """
        emu = self._make_uart_emu(tmp_path)
        uart = emu.peripherals.get("uart")
        termio = emu._termio
        assert uart is not None
        assert termio is not None
        written: list[bytes] = []
        monkeypatch.setattr(
            "pyremu.peripheral.uart.device.os.write",
            lambda fd, b: written.append(b) or len(b),
        )
        uart.set_console_echo(False)
        for b in b"hi\n":
            self._push_pair(emu, 0, b)

        termio.drain_tx_logs()

        assert b"".join(written) == b"hi\n"
        assert uart.tx_data() == b"hi\n"
        uart.close_logs()
        assert (tmp_path / "hart0.log").read_text() == "hi\n"

        termio.drain_tx_logs()
        assert b"".join(written) == b"hi\n"


class TestTxArchiveDaemon:
    """TX 归档守护线程在 eventfd 收到计数后归档 TX 条目.

    引擎每写入一个条目就增加发送通知 eventfd 的计数; 守护线程被唤醒后读出
    环形缓冲区, 把条目交给 UART 写入 hart 日志.
    """

    def _make_uart_emu(self, tmp_path) -> Emulator:
        emu = make_test_emu(harts_num=2, ram_size=8 * 1024 * 1024)
        if emu._termio is None:
            pytest.skip("TerminalIO not available (非交互式 TTY 环境)")
        uart = emu.peripherals.get("uart")
        assert uart is not None
        uart.set_hart_log_dir(str(tmp_path))
        return emu

    @staticmethod
    def _archived(
        termio,
        log_path: Path,
        expected: str = "hi\n",
    ) -> bool:
        """日志内容与读索引都已追平时返回 True.

        守护线程先写日志, 再推进 ``tx_log_rd``. 只读文件
        内容会在两步之间提前返回, 故以读索引追平写索引作为同一条件判断.
        """
        if termio.tx_log_rd != termio.tx_wr.value:
            return False
        try:
            return log_path.read_text() == expected
        except FileNotFoundError:
            return False

    def _push_pair(self, emu: Emulator, hid: int, byte: int) -> None:
        termio = emu._termio
        if termio is None:
            pytest.skip("TerminalIO not available (非交互式环境)")
        ecap = TX_CAP // 2
        e = termio.tx_wr.value
        termio.tx_buf[2 * (e % ecap)] = hid
        termio.tx_buf[2 * (e % ecap) + 1] = byte
        termio.tx_wr.value = (e + 1) & 0xFFFF_FFFF

    def test_archive_daemon_drains_on_notify(self, tmp_path):
        emu = self._make_uart_emu(tmp_path)
        termio = emu._termio
        assert termio is not None
        uart = emu.peripherals.get("uart")
        assert uart is not None
        try:
            termio.start_tx_archive_thread()
            # 推入 "hi\\n" 到 ring buffer, 与引擎一样在写入后增加 eventfd 计数.
            self._push_pair(emu, 0, ord("h"))
            self._push_pair(emu, 0, ord("i"))
            self._push_pair(emu, 0, ord("\n"))
            termio._notify_eventfd(termio._tx_notify_fd)

            log_path = tmp_path / "hart0.log"
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                if self._archived(termio, log_path):
                    break
                time.sleep(0.05)
            else:
                thr = termio._tx_archive_thread
                content = None
                if log_path.exists():
                    content = log_path.read_text(errors="replace")
                nfds = len(os.listdir("/proc/self/fd"))
                pytest.fail(
                    "归档 daemon 未将 TX 条目写入 hart 日志"
                    f"[diag: thread_alive={thr is not None and thr.is_alive()} "
                    f"tx_log_rd={termio.tx_log_rd} tx_wr={termio.tx_wr.value} "
                    f"log_exists={log_path.exists()} log_content={content!r} "
                    f"open_fds={nfds} notify_fd={termio._tx_notify_fd}]"
                )
            # 日志读索引已追平写索引, 全部条目在 stop 的最终读出之前已被消费
            assert termio.tx_log_rd == termio.tx_wr.value
        finally:
            termio.stop_tx_archive_thread()
            uart.close_logs()

    def test_archive_daemon_survives_high_fd_notify(self, tmp_path):
        """通知 eventfd 的编号不小于 1024 时, 归档 daemon 照常工作.

        poll() 不依赖 FD_SETSIZE 位掩码; 本测试用 dup2 把通知 eventfd 推到
        fd 1024, 验证归档 daemon 仍能读出条目并写入 hart 日志.
        """
        emu = self._make_uart_emu(tmp_path)
        termio = emu._termio
        assert termio is not None
        uart = emu.peripherals.get("uart")
        assert uart is not None
        high_fd = 1024
        orig_fd = termio._tx_notify_fd
        assert orig_fd < high_fd, "测试环境 fd 已被占用, 无法 dup2 到 1024"
        try:
            # 把通知 eventfd 复制到 fd 1024, 模拟长进程 fd 增长后的高位编号
            os.dup2(orig_fd, high_fd)
            termio._tx_notify_fd = high_fd
            termio.start_tx_archive_thread()
            self._push_pair(emu, 0, ord("h"))
            self._push_pair(emu, 0, ord("i"))
            self._push_pair(emu, 0, ord("\n"))
            termio._notify_eventfd(termio._tx_notify_fd)

            log_path = tmp_path / "hart0.log"
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                if self._archived(termio, log_path):
                    break
                time.sleep(0.05)
            else:
                thr = termio._tx_archive_thread
                pytest.fail(
                    "高编号通知 eventfd 下归档 daemon 未工作"
                    f"[diag: thread_alive={thr is not None and thr.is_alive()} "
                    f"notify_fd={termio._tx_notify_fd}]"
                )
            assert termio.tx_log_rd == termio.tx_wr.value
        finally:
            termio.stop_tx_archive_thread()
            termio._tx_notify_fd = orig_fd
            try:
                os.close(high_fd)
            except OSError:
                pass
            uart.close_logs()

    def test_termio_stop_closes_eventfds(self, tmp_path):
        """stop() 关闭 __init__ 创建的三个 eventfd, 全部 fd 属性置 -1.

        stop() 之后 fd 必须真正释放, 由 os.fstat 抛 OSError 确认; 再次 stop()
        不抛异常.
        """
        emu = self._make_uart_emu(tmp_path)
        termio = emu._termio
        assert termio is not None
        fd_names = (
            "_tx_notify_r",
            "_tx_notify_w",
            "_rx_notify_r",
            "_rx_notify_w",
            "_rx_drain_r",
            "_rx_drain_w",
            "_tx_stdout_fd",
        )
        saved = {n: getattr(termio, n) for n in fd_names}
        assert all(fd >= 0 for fd in saved.values())

        termio.stop()

        # 所有 fd 真正被关闭 (fstat 对已关闭 fd 抛 OSError)
        for name, fd in saved.items():
            with pytest.raises(OSError):
                os.fstat(fd)
            assert getattr(termio, name) == -1, f"{name} 应置 -1"
        # 幂等: 再次 stop 不抛异常, 属性保持 -1
        termio.stop()
        for name in fd_names:
            assert getattr(termio, name) == -1

    def test_start_after_stop_recreates_eventfds(self, tmp_path):
        """stop() 之后 start() 重建 eventfd, 守护线程不接触 fd=-1.

        调试器在 REPL 与运行模式之间往返时, stop() 关闭全部 eventfd 并把
        读端属性置为 -1, 随后的 start() 必须重建, 否则守护线程在
        ``poll.register(-1)`` 抛 ValueError.
        """
        emu = self._make_uart_emu(tmp_path)
        termio = emu._termio
        assert termio is not None

        termio.stop()
        for name in (
            "_tx_notify_r",
            "_rx_notify_r",
            "_rx_drain_r",
            "_tx_stdout_fd",
        ):
            assert getattr(termio, name) == -1, "stop() 后 fd 应置 -1"

        try:
            # start() 重建 eventfd, 读端属性恢复为有效 fd.
            termio.start()
            assert termio._tx_notify_r >= 0
            assert termio._rx_notify_r >= 0
            assert termio._rx_drain_r >= 0
            assert termio._tx_stdout_fd >= 0
        finally:
            termio.stop()

    def test_daemon_entries_guard_closed_notify_fd(self, tmp_path):
        """eventfd 已关闭 (fd=-1) 时 daemon 入口不得抛 ValueError.

        ``stop()`` 把读端 fd 置 -1 后, daemon 线程入口不得执行
        ``poll.register(-1, POLLIN)``. 三个 daemon 入口与 start 方法在 fd<0
        时直接返回, 不注册 poll、不启动线程.
        """
        emu = self._make_uart_emu(tmp_path)
        termio = emu._termio
        assert termio is not None
        termio.stop()  # 关闭全部 eventfd, fd 置 -1

        # start 方法: fd<0 时不启动线程, 也不改动 running 标志
        termio.start_tx_archive_thread()
        assert termio._tx_archive_thread is None
        assert termio._tx_archive_running is False
        termio.start_tx_drain_thread()
        assert termio._tx_drain_thread is None
        assert termio._tx_drain_running is False
        termio.start_rx_daemon()
        assert termio._rx_daemon_thread is None
        assert termio._rx_daemon_running is False

        # daemon 入口直接调用 (同步): fd<0 时经守卫直接返回,
        # 不执行 poll.register(-1).
        termio._tx_archive_running = True
        termio._tx_drain_running = True
        termio._rx_daemon_running = True
        termio._tx_archive_loop()
        termio._tx_drain_loop()
        termio._rx_daemon_loop()

    def test_emulator_close_releases_termio_fds(self, tmp_path):
        """Emulator 生命周期结束 (close) 释放 termio 的 eventfd.

        使用 Emulator 的调用方 (调试器退出 / 测试 teardown) 只需调一次
        ``emu.close()`` 即释放三个 eventfd; 未显式 close 的实例由 __del__ 释放.
        """
        emu = self._make_uart_emu(tmp_path)
        termio = emu._termio
        assert termio is not None
        saved = (
            termio._tx_notify_r,
            termio._tx_notify_w,
            termio._rx_notify_r,
            termio._rx_notify_w,
            termio._rx_drain_r,
            termio._rx_drain_w,
            termio._tx_stdout_fd,
        )
        assert all(fd >= 0 for fd in saved)

        emu.close()

        for fd in saved:
            with pytest.raises(OSError):
                os.fstat(fd)
        assert emu._closed is True
        # 幂等: 再次 close 不抛异常
        emu.close()


class _RxRingHarness:
    """接收环形缓冲区测试夹具: 构建 Emulator, 并直接写入接收环形缓冲区."""

    def _make_uart_emu(self, tmp_path) -> Emulator:
        emu = make_test_emu(harts_num=2, ram_size=8 * 1024 * 1024)
        if emu._termio is None:
            pytest.skip("TerminalIO not available (非交互式 TTY 环境)")
        uart = emu.peripherals.get("uart")
        assert uart is not None
        uart.set_hart_log_dir(str(tmp_path))
        return emu

    def _push_rx_ring(self, emu: Emulator, data: bytes) -> None:
        """直接写入接收环形缓冲区, 绕过 Rust termio 线程,
        不增加通知 eventfd 的计数."""
        termio = emu._termio
        if termio is None:
            pytest.skip("TerminalIO not available")
        for b in data:
            idx = termio.rx_wr.value
            termio.rx_buf[idx % RX_CAP] = b
            termio.rx_wr.value = (idx + 1) & 0xFFFF_FFFF


class TestRxDaemonDrainsWithoutReady(_RxRingHarness):
    """eventfd 未就绪时仍读出接收环形缓冲区.

    数据先写入接收环形缓冲区, eventfd 的计数随后增加. 守卫线程在两者之间被
    唤醒时 poll 尚未就绪, 该次迭代仍须把已到达的字节写入 UART FIFO.

    本测试令 eventfd 为空而接收环形缓冲区已有数据, 验证 ``_rx_daemon_tick``
    在 poll 未就绪时仍把字节写入 UART FIFO.
    """

    def test_rx_daemon_drains_without_ready(self, tmp_path):
        """eventfd 无计数时, 本次迭代仍读出接收环形缓冲区."""
        emu = self._make_uart_emu(tmp_path)
        termio = emu._termio
        assert termio is not None
        uart = emu.peripherals.get("uart")
        assert uart is not None
        try:
            # 接收环形缓冲区已有数据, 但 eventfd 无计数.
            self._push_rx_ring(emu, b"hi")
            assert termio.rx_wr.value != termio.rx_rd.value
            poll = select.poll()
            poll.register(termio._rx_notify_r, select.POLLIN)
            # eventfd 未就绪, poll 走 1ms 超时路径.
            assert termio._rx_daemon_tick(
                termio._rx_notify_r, poll, timeout_ms=1
            )
            assert bytes(uart._rx_fifo) == b"hi"
            assert termio.rx_wr.value == termio.rx_rd.value
        finally:
            uart.close_logs()
            termio.stop()


class TestRxDaemonStopNotify(_RxRingHarness):
    """Ctrl+Q 的事件通知必须置位唤醒事件.

    Rust termio 线程识别 Ctrl+Q 后直接置位 CPU 引擎的停止标志, 并向接收通知
    eventfd 增加 1 个计数; 该路径不向接收环形缓冲区写入字节, ``drain_rx``
    因而不置位 ``Emulator._wake_event``. 全部 hart 处于 WFI 时引擎不执行指令,
    主线程阻塞在该事件上, 停止标志没有别的送达途径.
    """

    def test_stop_notify_sets_wake_event(self, tmp_path):
        """eventfd 有计数而接收环形缓冲区为空时, 唤醒事件仍被置位."""
        emu = self._make_uart_emu(tmp_path)
        termio = emu._termio
        assert termio is not None
        try:
            emu._wake_event.clear()
            # 接收环形缓冲区为空: 该计数不计入任何输入.
            assert termio.rx_wr.value == termio.rx_rd.value
            os.write(termio._rx_notify_w, (1).to_bytes(8, "little"))
            poll = select.poll()
            poll.register(termio._rx_notify_r, select.POLLIN)
            assert termio._rx_daemon_tick(
                termio._rx_notify_r, poll, timeout_ms=1
            )
            assert emu._wake_event.is_set(), "Ctrl+Q 通知应置位唤醒事件"
            assert termio.rx_wr.value == termio.rx_rd.value, (
                "通知字节不得进入接收环形缓冲区"
            )
        finally:
            uart = emu.peripherals.get("uart")
            if uart is not None:
                uart.close_logs()
            termio.stop()


class TestRxRoomRefill(_RxRingHarness):
    """FIFO 被填满后引起输入停顿的回归测试.

    FIFO 满时 ``drain_rx`` 每次写入的字节数不超过 FIFO 的空位数, 其余字节留在
    接收环形缓冲区. 受调试程序从 RXDATA 读出一个字节后, FIFO 空出一个槽位,
    此时接收环形缓冲区有数据而 FIFO 有空位; 修复前这一状态没有任何唤醒源,
    只能等守护线程的下一次超时轮询, 故 FIFO 被填满过一次之后, 剩余的字节要等
    下一次超时轮询才进入 FIFO.

    修复后 ``UART._accept_input()`` 在读出字节时经回调调用 ``drain_rx``, 同一次
    操作内即完成续写.
    """

    def test_read_rxdata_notifies_slot_freed(self):
        """从 RXDATA 读出一个字节后必须执行回调函数, 修复前该回调是空函数."""
        calls: list[int] = []
        uart = _make_uart([])
        uart.set_rx_room_notifier(lambda: calls.append(1))
        uart.preload(b"a")
        assert uart.read(UART_REG_RXDATA, 1) == b"a"
        assert calls == [1]

    def test_read_rxdata_on_empty_fifo_keeps_quiet(self):
        """FIFO 已空时读 RXDATA 不会空出槽位, 不得触发回调."""
        calls: list[int] = []
        uart = _make_uart([])
        uart.set_rx_room_notifier(lambda: calls.append(1))
        # 空 FIFO 返回 UART_RXFIFO_EMPTY (bit31=1), 低字节为 0
        assert uart.read(UART_REG_RXDATA, 1) == b"\x00"
        assert calls == []

    def test_ring_residue_enters_fifo_on_rxdata_read(self, tmp_path):
        """FIFO 满时留在接收环形缓冲区的字节, 必须在读出字节的同一次操作内写入.

        修复前读出字节只空出一个槽位, 剩余的数据要等守护线程的下一次超时轮询;
        修复后读操作内即经回调完成续写.
        """
        emu = self._make_uart_emu(tmp_path)
        termio = emu._termio
        uart = emu.peripherals.get("uart")
        assert termio and uart
        try:
            uart.set_rx_room_notifier(termio.drain_rx)
            uart.preload(b"f" * UART_RX_FIFO_SIZE)  # FIFO 填满
            self._push_rx_ring(
                emu, b"tail"
            )  # 4 字节留在接收环形缓冲区, 不增加通知 eventfd 的计数
            assert len(uart._rx_fifo) == UART_RX_FIFO_SIZE
            assert uart.read(UART_REG_RXDATA, 1) == b"f"
            # 读出 1 个字节后立即由接收环形缓冲区续写 1 个字节,
            # FIFO 内的字节数不变
            assert len(uart._rx_fifo) == UART_RX_FIFO_SIZE
            assert bytes(uart._rx_fifo[-1:]) == b"t"
            assert termio.rx_wr.value - termio.rx_rd.value == 3
        finally:
            uart.set_rx_room_notifier(None)
            uart.close_logs()
            termio.stop()

    def test_termio_start_binds_notifier_and_stop_unbinds(self, tmp_path):
        """start() 期间绑定槽位回调, stop() 后解绑."""
        emu = self._make_uart_emu(tmp_path)
        termio = emu._termio
        uart = emu.peripherals.get("uart")
        assert termio and uart
        try:
            termio.start()
            assert uart._on_rx_room is not None
        finally:
            termio.stop()
        assert uart._on_rx_room is None


# ============================================================
#  TX watermark 电平中断: 回归
# ============================================================


class TestTxWatermarkInterrupt:
    """TX watermark 电平中断: txcnt>0 时 IP.txwm 恒置位.

    该位在读取时按 FIFO 当前占用与比较阈值算出, 不在 TXDATA 写入时置位.
    旧实现 IP.txwm 依赖 Python TXDATA 写路径锁存, 而 Linux 启动后 TXDATA 写由
    Rust 批量引擎直接处理, 不经 Python `_write_reg`, 故 IP.txwm 恒为 0;
    sifive 驱动 start_tx 使能 IE.txwm 后永远等不到中断, 用户态 tty 输出的
    shell 提示符与输入回显全部留在内核 TX 环形缓冲, 仅内核 printk 经轮询
    console 路径可见。且旧 `_update_plic_rx` 只按 RX 状态拉 PLIC 线,
    IE.txwm 使能从不触发中断。
    """

    REG_TXCTRL = 0x08
    REG_IE = 0x10
    REG_IP = 0x14

    def _read_ip(self, uart: UART) -> int:
        return int.from_bytes(uart.read(self.REG_IP, 4), "little")

    def test_ip_txwm_set_by_txcnt_without_any_txdata_write(self):
        """txcnt=1 时 IP.txwm 立即可读为 1: 无需任何 TXDATA 写经过 Python.

        旧行为下本测试失败: 未写过 TXDATA 时 IP 读出 0。
        """
        uart = _make_uart([])
        # Linux sifive 驱动 probe: txctrl = TXEN | (1 << TXCNT_SHIFT)
        uart.write(self.REG_TXCTRL, (0x1 | (1 << 16)).to_bytes(4, "little"))
        assert self._read_ip(uart) & UART_IP_TXWM

    def test_ip_txwm_clear_when_txcnt_zero(self):
        """txcnt=0 时比较条件永不成立, IP.txwm 读 0."""
        uart = _make_uart([])
        uart.write(self.REG_TXCTRL, (0x1).to_bytes(4, "little"))  # 仅 TXEN
        assert not (self._read_ip(uart) & UART_IP_TXWM)

    def test_ie_txwm_raises_plic_line(self):
        """IE.txwm 使能且比较条件成立时, PLIC 中断线拉高; 旧行为是从不拉高."""

        plic = PLIC(base_addr=0x0C00_0000, irqs_num=4, num_contexts=2)
        uart = UART(base=0x1000_0000, plic=plic, irq=1)
        uart.write(self.REG_TXCTRL, (0x1 | (1 << 16)).to_bytes(4, "little"))
        assert not plic.pending[1], "IE 未使能时不应挂起"
        uart.write(self.REG_IE, (0x1).to_bytes(4, "little"))  # IE.txwm
        assert plic.pending[1], "IE.txwm 使能后 PLIC 线必须拉高"
        # 驱动排空后关闭 IE.txwm ->线拉低
        uart.write(self.REG_IE, (0x0).to_bytes(4, "little"))
        assert not plic.pending[1]

    def test_ip_register_is_read_only(self):
        """SiFive spec: IP 为电平状态只读寄存器, 写入被忽略."""
        uart = _make_uart([])
        uart.write(self.REG_TXCTRL, (0x1 | (1 << 16)).to_bytes(4, "little"))
        uart.write(self.REG_IP, (0xFFFF_FFFF).to_bytes(4, "little"))
        assert self._read_ip(uart) & UART_IP_TXWM, "IP 写入不得改变 txwm 的电平"

    def test_ip_combines_tx_and_rx(self):
        """TX 比较条件成立且 RX 非空时, IP 两位均置位."""
        uart = _make_uart([])
        uart.write(self.REG_TXCTRL, (0x1 | (1 << 16)).to_bytes(4, "little"))
        uart.preload(b"x")
        ip = self._read_ip(uart)
        assert ip & UART_IP_TXWM and ip & UART_IP_RXWM


class TestRxWatermarkInterrupt:
    """RX 触发阈值 rxcnt 位于 rxctrl bits[18:16], 与 txcnt 同偏移.

    旧实现误从 bits[2:0] 取 rxcnt, 而 Linux sifive 驱动 probe 写
    rxctrl = RXEN|(0<<16) = 0x1, 旧代码读到 rxcnt=1 即 rxen 位, 单字节输入使
    FIFO 占用为 1, 不满足 1>1, 故永不触发 RX 中断。交互终端中逐字符输入时
    单字节留在接收缓冲区: 命令后的 \\n 等剩余的字节永远不被受调试程序读取,
    表现为输入冻结, 即 zsh 下 UP ARROW 召回命令后回车无响应。对照 QEMU
    sifive_uart: SIFIVE_UART_GET_RXCNT(rxctrl) = ((rxctrl) >> 16) & 0x7。
    """

    REG_RXCTRL = 0x0C
    REG_IE = 0x10
    REG_IP = 0x14
    RXEN = 0x1

    def _read_ip(self, uart: UART) -> int:
        return int.from_bytes(uart.read(self.REG_IP, 4), "little")

    def test_rxwm_single_byte_after_driver_probe_write(self):
        """驱动 probe 写 rxctrl=RXEN (rxcnt=0) 后, 单字节即置位 IP.rxwm.

        旧行为: rxcnt 误读 bits[2:0]=1 即 rxen 位, 单字节不置位, 故本测试失败。
        """
        uart = _make_uart([])
        uart.write(self.REG_RXCTRL, self.RXEN.to_bytes(4, "little"))
        uart.preload(b"x")
        assert self._read_ip(uart) & UART_IP_RXWM

    def test_rxwm_single_byte_raises_plic_line(self):
        """rxctrl=RXEN + IE.rxwm 使能时, 单字节 preload 必须拉高 PLIC 线.

        锁定冻结场景: 最后一个字节留在 FIFO 且 PLIC 不挂起, 受调试程序永不读取.
        """
        plic = PLIC(base_addr=0x0C00_0000, irqs_num=4, num_contexts=2)
        uart = UART(base=0x1000_0000, plic=plic, irq=1)
        uart.write(self.REG_RXCTRL, self.RXEN.to_bytes(4, "little"))
        uart.write(self.REG_IE, (0x2).to_bytes(4, "little"))  # IE.rxwm
        uart.preload(b"\n")
        assert plic.pending[1], "单字节到达且阈值满足时 PLIC 线必须拉高"

    def test_rxwm_respects_rxcnt_threshold(self):
        """rxcnt=1 (bits[18:16]) 时: 1 字节不触发, 第 2 字节触发."""
        uart = _make_uart([])
        uart.write(
            self.REG_RXCTRL, (self.RXEN | (1 << 16)).to_bytes(4, "little")
        )
        uart.preload(b"a")
        assert not (self._read_ip(uart) & UART_IP_RXWM)
        uart.preload(b"b")
        assert self._read_ip(uart) & UART_IP_RXWM

    def test_rxctrl_write_reevaluates_plic_line(self):
        """降低 rxcnt 使既有 FIFO 内容满足触发条件后, 写 RXCTRL 立即拉高 PLIC.

        旧实现 RXCTRL 写路径不调用 _publish_state, 中断线状态滞后。
        """
        plic = PLIC(base_addr=0x0C00_0000, irqs_num=4, num_contexts=2)
        uart = UART(base=0x1000_0000, plic=plic, irq=1)
        uart.write(
            self.REG_RXCTRL, (self.RXEN | (1 << 16)).to_bytes(4, "little")
        )
        uart.write(self.REG_IE, (0x2).to_bytes(4, "little"))
        uart.preload(b"a")  # 占用 1, rxcnt=1 ->不满足
        assert not plic.pending[1]
        # 驱动重写 rxcnt=0, 既有字节立即满足触发条件
        uart.write(self.REG_RXCTRL, self.RXEN.to_bytes(4, "little"))
        assert plic.pending[1], "rxcnt 降低后既有 FIFO 数据必须立即触发中断"


class TestUartNativeRegsPublish:
    """UART 寄存器字段与加速执行侧持久上下文的同步.

    加速执行期间 Rust 内联应答受调试程序的 IP/IE 读, 数据源是持久上下文而非
    每轮 marshall 的快照; 设备侧状态变化必须即时同步, 否则 batch 内新到的
    RX 数据对受调试程序不可见, 其中断服务程序读 IP 得 rxwm=0 而不读 RXDATA。
    """

    def test_register_fields_follow_device_state(self):
        """无需重新 marshall, 寄存器字段随设备状态变化即时更新."""
        ctx = FfiUartCtx()
        uart = UART(base=0x1000_0000)
        uart._ffi_ctx = ctx
        uart._ie = 1 << 1
        uart.preload(b"AB")
        assert ctx.rx_fifo_len == 2
        assert ctx.ie == 1 << 1
        # 受调试程序从 RXDATA 读出一个字节后, 该字段同步减一
        uart.read(0x04, 1)
        assert ctx.rx_fifo_len == 1
        uart.clear_rx()
        assert ctx.rx_fifo_len == 0
        # 使能位与阈值寄存器写入同样即时可见
        uart.write(0x10, (0).to_bytes(4, "little"))
        assert ctx.ie == 0
        uart.write(0x08, (1 << 16).to_bytes(4, "little"))
        assert ctx.txctrl == 1 << 16
        uart.write(0x0C, (1 << 16).to_bytes(4, "little"))
        assert ctx.rxctrl == 1 << 16

    def test_missing_context_is_noop(self):
        """未启用加速库 (无 _ffi_ctx) 时状态变化不得抛异常."""
        uart = UART(base=0x1000_0000)
        assert uart._ffi_ctx is None
        uart._ie = 1 << 1
        uart.preload(b"AB")
        uart.read(0x04, 1)
        uart.clear_rx()
        assert uart._ffi_ctx is None


# ============================================================
#  经执行流水线写 UART TXDATA
# ============================================================


class TestUartFlush:
    """UART TXDATA 字节级即时输出: 每字节写 _write_reg 立即回调."""

    @staticmethod
    def _sb(rs1: int, rs2: int, imm: int) -> int:
        imm12 = imm & 0xFFF
        return (
            ((imm12 >> 5) << 25)
            | (rs2 << 20)
            | (rs1 << 15)
            | (0b000 << 12)
            | ((imm12 & 0x1F) << 7)
            | 0b0100011
        )

    @staticmethod
    def _lui(rd: int, imm20: int) -> int:
        return ((imm20 & 0xFFFFF) << 12) | (rd << 7) | 0b0110111

    def test_txdata_triggers_immediate_callback(self):
        """TXDATA 写入立即触发 _tx_callback (字节级, 无行缓冲)."""
        emu = Emulator(harts_num=1, ram_size=128 * 1024 * 1024)
        captured: list[str] = []

        def cap(text: str) -> None:
            captured.append(text)

        assert emu.peripherals.get("uart") is not None
        emu.peripherals.get("uart")._tx_callback = cap
        hart = emu.harts[0]

        hart.gprs[11] = 0x41
        hart.pc = 0x80000000
        code = self._lui(10, 0x10000).to_bytes(4, "little") + self._sb(
            10, 11, 0
        ).to_bytes(4, "little")
        emu.bus.write(0x80000000, code)

        emu.step()  # LUI
        emu.step()  # SB -> TXDATA -> _tx_callback('A')

        assert len(captured) >= 1, f"TXDATA 写入应立即回调, 实际: {captured}"

    def test_multiple_bytes_each_trigger_callback(self):
        """多个 TXDATA 写入各自独立触发回调."""
        emu = Emulator(harts_num=1, ram_size=128 * 1024 * 1024)
        captured: list[str] = []

        def cap(text: str) -> None:
            captured.append(text)

        assert emu.peripherals.get("uart") is not None
        emu.peripherals.get("uart")._tx_callback = cap

        uart_base = 0x10000000
        code_addr = 0x80000000
        lui_imm = (uart_base >> 12) & 0xFFFFF
        code = self._lui(10, lui_imm).to_bytes(4, "little") + self._sb(
            10, 11, 0
        ).to_bytes(4, "little")
        emu.bus.write(code_addr, code)
        hart = emu.harts[0]
        hart.gprs[11] = 0x41  # 'A'
        hart.pc = code_addr

        emu.step()  # LUI
        emu.step()  # SB: 'A'

        hart.gprs[11] = 0x42  # 'B'
        hart.pc = code_addr
        emu.step()  # LUI
        emu.step()  # SB: 'B'

        assert len(captured) >= 2, f"两字节应各自回调, 实际: {captured}"

    def test_bus_write_to_uart_triggers_output(self):
        """总线写 UART 地址直接输出, 无 set_writer 依赖."""
        emu = Emulator(harts_num=2, ram_size=128 * 1024 * 1024)
        assert emu.peripherals.get("uart") is not None
        captured: list[str] = []

        def cap(text: str) -> None:
            captured.append(text)

        emu.peripherals.get("uart")._tx_callback = cap

        # 直接通过总线写 UART TXDATA: 无需 set_writer
        emu.bus.write(0x10000000, b"X")
        emu.bus.write(0x10000000, b"Y")

        assert len(captured) >= 2, f"两字节应各自回调, 实际: {captured}"
