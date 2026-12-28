#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""终端 I/O 的后台转发.

``TerminalIO`` 在 UART 模型与宿主终端之间搬运字节, 由 Emulator 创建并注入;
调试器在 REPL 与运行模式之间切换时调用 ``start`` 与 ``stop``.

数据流:

    stdin -> Rust termio 线程 -> 接收环形缓冲区 -> drain_rx -> UART 接收缓冲区
    TXDATA -> 发送环形缓冲区 -> 归档线程 -> consume_tx_byte -> stdout

libtermio.so 可用时由 Rust 线程接管 stdin、stdout 与终端属性; 不可用时由调用方
显式调用 ``start_fallback()`` 启动 ``FallbackPoller``, 以固定间隔轮询 stdin.
两种后端都只把输入写入接收环形缓冲区, 由同一个读出路径写入 UART.

索引与通知:

- 接收环形缓冲区由输入后端 (Rust 线程或回退轮询) 写 ``rx_wr``, Python 写
  ``rx_rd``; 推进 ``rx_rd`` 即发布消费进度, 输入后端据此在容量不足时暂停
  读取 stdin.
- 发送环形缓冲区由 CPU 引擎写 ``tx_wr``, 归档线程写 ``tx_drain`` 并提交
  stdout; Python 日志消费者维护独立的 ``_tx_log_rd``, 两者互不推进对方的索引.
- 发送通知唤醒归档线程, 接收通知唤醒接收守护线程, 接收排空通知唤醒 Rust 线程
  继续投递 stdin. 通知计数不会因消费方暂时未运行而丢失.

Usage:
    term = TerminalIO(uart, wake_event, stdio_fds=(stdin_fd, stdout_fd))
    native = term.start()  # True: Rust 线程接管终端; False: 原生后端不可用
    term.start_fallback()  # 显式启动 Python 轮询后端
    term.drain_rx()        # 把接收环形缓冲区的字节写入 UART 接收缓冲区
    term.drain_tx_logs()   # 把发送条目记入 hart 日志
    term.stop()            # 停止线程, 恢复终端, 读出残留数据
"""

from __future__ import annotations

import atexit
import ctypes
from dataclasses import dataclass
import os
import threading
from typing import Any, Callable, TYPE_CHECKING

from pyremu.basic_types import IntPair
from pyremu.nexus import (
    termio_attach,
    termio_available,
    termio_is_running,
    termio_stop,
    TermIoHandle,
)
from pyremu.termio.ansi import TerminalDisplay
from pyremu.termio.fallback import FallbackPoller
from pyremu.termio.notify import NotifyOps
from pyremu.termio.rings import ByteRing, RX_CAP, TxRing
from pyremu.termio.rx_ops import RxOps
from pyremu.termio.tty_ops import TtyOps
from pyremu.termio.tx_ops import TxOps

if TYPE_CHECKING:
    from pyremu.peripheral.uart import UART


class TerminalIOError(RuntimeError):
    """原生终端后端启动失败."""


@dataclass(frozen=True)
class TerminalHooks:
    """终端会话的可选回调与外部中断上下文."""

    ext_irq: Any = None
    on_irq: Callable[[int, bool], None] | None = None
    on_stop: Callable[[], None] | None = None


class TerminalIO(NotifyOps, TtyOps, RxOps, TxOps):
    """终端 I/O 管理器: 封装后台线程的启动与停止, 以及环形缓冲区数据的读出.

    作为 UART 外设的可选组件由 Emulator 创建并注入, 调试器在 REPL 与运行模式
    之间切换时调用 start 与 stop.
    """

    def __init__(
        self,
        uart: UART,
        wake_event: threading.Event,
        stdio_fds: IntPair = (0, 1),
        hooks: TerminalHooks | None = None,
    ) -> None:
        """stdio_fds 为 (stdin 文件描述符, stdout 文件描述符).

        on_stop 在回退后端读到 Ctrl+Q 时调用, 用于停止模拟.
        """
        hooks = hooks or TerminalHooks()
        self._uart = uart
        self._wake_event = wake_event
        self._stdin_fd, self._stdout_fd = stdio_fds
        self._ext_irq = hooks.ext_irq  # FfiExtIrqCtx or None
        # 设备中断注入回调 (``DeviceIrqSink``): 同步 PLIC 挂起状态并设置
        # 持久数组, 使 batch 内 Rust 内联仲裁能立即看到新到达的 UART 数据。
        # 为 None 时退化为仅置 ext_irq 通知位, 供独立使用场景。
        self._on_irq = hooks.on_irq

        # 发送环形缓冲区: 每个条目为 [hart 编号, 字节]. CPU 引擎写 tx_wr,
        # 归档线程写 tx_drain 并提交 stdout; Python 日志消费者另持 _tx_log_rd.
        self._tx = TxRing()
        self._tx_log_rd = 0
        self._tx_drain_lock = threading.Condition()

        # 接收环形缓冲区: Rust 写 rx_wr, Python 写 rx_rd. 推进 rx_rd 即向
        # Rust 发布消费进度, 对端据此在接收缓冲区容量不足时暂停读取 stdin.
        self._rx = ByteRing(RX_CAP)
        self._rx_drain_lock = threading.Lock()

        # 共享控制位与接收通知标志: stop_flag 置 1 后 Rust 线程退出;
        # pause_flag 由调试器置位; rx_notify 由 Rust 写入环形缓冲区后置 1.
        self._stop_flag = ctypes.c_uint8(0)
        self._pause_flag = ctypes.c_uint8(0)
        self._rx_notify = ctypes.c_uint8(0)

        # 运行状态与进入运行模式前保存的终端属性
        self._native_active = False
        self._is_echo_muted = False
        self._atexit_registered = False
        self._saved_term_attrs: list | None = None
        self._start_error: str | None = None
        self._display: TerminalDisplay | None = None
        self._host_size: IntPair | None = None

        # 控制台回显: 终端未接管 stdout 时由 UART 经该回调写出.
        if self._uart is not None:
            self._uart.set_tx_callback(self._write_stdout)

        # libtermio.so 不可用时的 Python 输入轮询后端. 两种后端都写入同一个
        # 接收环形缓冲区, 由 drain_rx 统一搬运到 UART.
        self._fallback = FallbackPoller(
            self._rx,
            self._stdin_fd,
            self._notify_rx_written,
            on_stop=hooks.on_stop,
        )

        # tx_notify, rx_notify, rx_drain 所使用的并发通信 eventfd
        self._create_notify_fds()
        self._tx_drain_running = False
        self._tx_drain_thread: threading.Thread | None = None

        # 发送归档守护线程: 异步把环形缓冲区写入 hart 日志,
        # 与单轮加速执行循环解耦
        self._tx_archive_running = False
        self._tx_archive_thread: threading.Thread | None = None

        # 接收守护线程: 持续把环形缓冲区的字节写入 UART 接收缓冲区,
        # 与指令执行解耦
        self._rx_daemon_running = False
        self._rx_daemon_thread: threading.Thread | None = None

    @property
    def tx_notify_w(self) -> int:
        """TX 通知的 eventfd, 传给 Rust 的 UartInfo.tx_notify_fd.

        Rust CPU 引擎每写入一个发送条目后向该 fd 写 8 字节计数器, 唤醒发送
        归档线程. 计数器不会因消费端未运行而丢失写入.
        """
        return self._tx_notify_fd

    @property
    def tx_buf(self):
        """发送环形缓冲区的 ctypes 字节数组."""
        return self._tx.buf

    @property
    def tx_stdout_fd(self) -> int:
        """终端线程写 stdout 的 eventfd, 传给 UartInfo.tx_stdout_fd."""
        return self._tx_stdout_fd

    @property
    def native_tx_stdout_fd(self) -> int:
        """Rust 输出线程使用的 eventfd; 启用显示层时为 -1."""
        if self._display is not None:
            return -1
        return self._tx_stdout_fd

    @property
    def tx_wr(self):
        """发送写索引 ctypes 对象, 由 CPU 引擎写, 按 32 位单调递增."""
        return self._tx.wr

    @property
    def rx_notify(self):
        """接收通知标志 ctypes 对象.

        Rust termio 线程写入接收环形缓冲区后置 1; 消费方确认缓冲区为空后清零.
        """
        return self._rx_notify

    @property
    def rx_buf(self):
        """接收环形缓冲区的 ctypes 字节数组."""
        return self._rx.buf

    @property
    def rx_wr(self):
        """接收写索引 ctypes 对象, 由输入后端写."""
        return self._rx.wr

    @property
    def rx_rd(self):
        """接收读索引 ctypes 对象, 由 Python 写."""
        return self._rx.rd

    @property
    def tx_drain(self):
        """发送读出索引 ctypes 对象, 由 Rust 线程写, Python 只读."""
        return self._tx.drain

    @property
    def tx_log_rd(self) -> int:
        """日志消费者的独立读索引."""
        return self._tx_log_rd

    @property
    def native_active(self) -> bool:
        """Rust termio 线程是否正在运行并接管终端."""
        return self._native_active

    @property
    def start_error(self) -> str | None:
        """最近一次启动失败的说明; 成功启动后为 None."""
        return self._start_error

    def start(self) -> bool:
        """启动原生终端后台 I/O.

        Returns:
            True: Rust 线程接管终端;
            False: libtermio.so 不可用, 未启动任何后端, 由调用方决定是否调用
            ``start_fallback()``.

        Raises:
            TerminalIOError: libtermio.so 可用但终端线程启动失败.
        """
        if self._is_running():
            return self._native_active
        self._start_error = None
        if not termio_available():
            self._start_error = "libtermio.so 不可用"
            return False
        self._prepare_start()
        result = termio_attach(self._build_handle())
        if result != 0:
            self._restore_failed_start()
            self._start_error = f"terminal_io_attach 返回 {result}"
            raise TerminalIOError(self._start_error)
        self._native_active = True
        self._uart.set_console_echo(False)
        self._uart.set_console_submit(self._display is not None)
        self._is_echo_muted = True
        self._start_display()
        if not self._atexit_registered:
            # 进程异常退出时恢复终端
            atexit.register(self.stop)
            self._atexit_registered = True
        self.start_tx_archive_thread()
        self.start_rx_daemon()
        return True

    def start_fallback(self) -> bool:
        """显式启动 Python 轮询后端与收发守护线程.

        Returns:
            True: 轮询线程与收发守护线程已启动;
            False: 轮询线程未启动, 原因写入 ``start_error``.
        """
        if self._is_running():
            return self._fallback.is_running
        self._start_error = None
        self._prepare_start()
        self._fallback.start()
        if not self._fallback.is_running:
            self._restore_failed_start()
            self._start_error = "Python 轮询后端未启动"
            return False
        if self._display is not None and self._uart is not None:
            self._uart.set_console_echo(False)
            self._uart.set_console_submit(True)
            self._is_echo_muted = True
            self._start_display()
        self.start_tx_archive_thread()
        self.start_rx_daemon()
        return True

    def _prepare_start(self) -> None:
        """启动前重建 eventfd、重置标志并进入逐字节转发模式."""
        # 必须先重建 eventfd, 否则线程在 poll.register(-1) 抛未捕获异常.
        if self._tx_notify_r < 0:
            self._create_notify_fds()

        # 受调试程序从 RXDATA 读出字节后由 UART 回调 drain_rx, 就地写入接收环形
        # 缓冲区中剩余的字节, 不必等守护线程被唤醒.
        if self._uart is not None:
            self._uart.set_rx_room_notifier(self.drain_rx)
        self._configure_display()

        self._stop_flag.value = 0
        self._pause_flag.value = 0
        # 进入运行模式: 终端改为逐字节转发, 并丢弃运行前误敲的输入.
        self._enter_raw_mode()
        if self._uart is not None:
            self._uart.clear_rx()

    def _configure_display(self) -> None:
        """按宿主终端尺寸创建 ANSI 显示层."""
        self._clear_display()
        if self._uart is None:
            return
        try:
            size = os.get_terminal_size(self._stdout_fd)
        except OSError:
            return
        self._host_size = (size.columns, size.lines)
        display = TerminalDisplay(size.columns, size.lines)
        self._display = display
        self._uart.set_tx_transform(display.feed)

    def _clear_display(self) -> None:
        self._display = None
        self._host_size = None
        if self._uart is not None:
            self._uart.set_tx_transform(None)

    def _start_display(self) -> None:
        if self._display is not None and self._uart is not None:
            self._uart.write_console_bytes(self._display.start())

    def _refresh_terminal_size(self) -> None:
        """检测宿主终端尺寸变化并重绘当前显示层."""
        display = self._display
        if display is None or self._uart is None:
            return
        try:
            size = os.get_terminal_size(self._stdout_fd)
        except OSError:
            return
        current = (size.columns, size.lines)
        if current == self._host_size:
            return
        self._host_size = current
        self._uart.write_console_bytes(display.resize(*current))

    def _restore_failed_start(self) -> None:
        """启动失败时撤销启动前设置的回调、终端属性与标志."""
        if self._uart is not None:
            self._uart.set_rx_room_notifier(None)
        self._clear_display()
        self._exit_raw_mode()
        self._stop_flag.value = 0
        self._pause_flag.value = 0

    def stop(self) -> None:
        """停止后台 I/O, 恢复终端属性, 读出残留数据.

        顺序敏感: Rust 线程退出前会把发送条目读出并写入 stdout, 此时
        tx_drain 追平 tx_wr. 残留条目须先在回显关闭的状态下归档日志, 最后
        才把控制台回显交还给 UART 的待发送队列, 避免重复输出.
        """
        # 先解除 UART 的槽位通知回调: 停止受理新的 stdin 数据
        if self._uart is not None:
            self._uart.set_rx_room_notifier(None)
        # 再停接收守护线程
        self.stop_rx_daemon()
        # 再停发送归档线程; 线程退出后由 stop_tx_archive_thread 完成最后一次读出
        self.stop_tx_archive_thread()

        if termio_is_running():
            self._stop_flag.value = 1
            self._wake_event.set()
            # 唤醒阻塞在 poll(-1) 的 Rust 线程, 使其看到 stop_flag 退出:
            # 线程仅在接收排空 eventfd 或 stdin 可读时从 poll 返回.
            self._notify_rx_drained()
            termio_stop()
        # 原生线程未接管时停止回退轮询; 未启动时为空操作.
        self._fallback.stop()

        # 读出 RX 与 TX 日志中尚未处理的数据
        self.drain_rx()
        self.drain_tx_logs()
        if self._uart is not None:
            self._uart.flush_tx_pending()
        if self._display is not None and self._uart is not None:
            self._uart.write_console_bytes(self._display.leave())
        self._clear_display()
        if self._native_active:
            self._native_active = False
        if self._is_echo_muted and self._uart is not None:
            self._is_echo_muted = False
            self._uart.set_console_echo(True)
            self._uart.set_console_submit(True)
        self._exit_raw_mode()
        # 显式关闭全部 eventfd: 否则长进程/测试套件中会积累到 3k+ fd,
        # 触发 select() fd>=1024 的上限.
        self._close_notify_fds()

    def pause(self) -> None:
        """暂停终端线程读取 stdin; 已进入接收缓冲区的字节仍可被读出."""
        if self._native_active:
            self._pause_flag.value = 1
            self._notify_rx_drained()

    def resume(self) -> None:
        """恢复终端线程读取 stdin."""
        self._pause_flag.value = 0
        self._notify_rx_drained()

    def _build_handle(self) -> TermIoHandle:
        """构建传给 ``terminal_io_start`` 的 FFI 结构体.

        指针字段指向本实例的 ctypes 缓冲区; Rust 侧在调用返回前复制全部
        字段, 结构体本身无需长期存活.
        """
        h = TermIoHandle()
        h.stdin_fd = self._stdin_fd
        h.stdout_fd = self._stdout_fd
        h.rx.ring.buf = ctypes.addressof(self._rx.buf) or 0
        h.rx.ring.cap = self._rx.capacity
        h.rx.ring.wr = ctypes.addressof(self._rx.wr)
        h.rx.ring.rd = ctypes.addressof(self._rx.rd)
        h.rx.notify = ctypes.addressof(self._rx_notify)
        h.rx.notify_fd = self._rx_notify_w
        h.rx.drain_fd = self._rx_drain_r
        h.tx.ring.buf = ctypes.addressof(self._tx.buf) or 0
        h.tx.ring.cap = self._tx.entry_cap
        h.tx.ring.wr = ctypes.addressof(self._tx.wr)
        h.tx.ring.rd = ctypes.addressof(self._tx.drain)
        h.tx.notify_fd = self.native_tx_stdout_fd
        h.stop_flag = ctypes.addressof(self._stop_flag)
        h.pause_flag = ctypes.addressof(self._pause_flag)
        return h

    def _is_running(self) -> bool:
        """后台 I/O 是否已启动."""
        return termio_is_running() or self._fallback.is_running
