#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""终端 I/O 的后台转发.

``TerminalIO`` 在 UART 模型与宿主终端之间搬运字节, 由 Emulator 创建并注入;
调试器在 REPL 与运行模式之间切换时调用 ``start`` 与 ``stop``.

数据流:

    stdin -> Rust termio 线程 -> 接收环形缓冲区 -> drain_rx -> UART 接收缓冲区
    TXDATA -> 发送环形缓冲区 -> 归档线程 -> consume_tx_byte -> stdout

libtermio.so 可用时由 Rust 线程接管 stdin、stdout 与终端属性; 不可用时退化为
``FallbackPoller``, 以固定间隔轮询 stdin. 两种后端都只把输入写入接收环形缓冲区,
由同一个读出路径写入 UART; 终端属性在回退时由调试器设置.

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
    native = term.start()  # True: Rust 线程接管终端; False: Python 回退
    term.drain_rx()        # 把接收环形缓冲区的字节写入 UART 接收缓冲区
    term.drain_tx_logs()   # 把发送条目记入 hart 日志
    term.stop()            # 停止线程, 恢复终端, 读出残留数据
"""

from __future__ import annotations

import atexit
from contextlib import suppress
import ctypes
import os
import select
import sys
import termios
import threading
from typing import Any, Callable, TYPE_CHECKING

if TYPE_CHECKING:
    from pyremu.peripheral.uart import UART

from pyremu.nexus import (
    termio_attach,
    termio_available,
    termio_is_running,
    termio_stop,
    TermIoHandle,
)
from pyremu.termio.fallback import FallbackPoller
from pyremu.termio.rings import ByteRing, RX_CAP, TxRing
from pyremu.utils.mask import mask32

# 发送归档线程的最长等待. 通知丢失或调度延迟时仍按该间隔读出一次, 不把输出
# 推迟到下一次 MMIO 退出.
TX_ARCHIVE_WAIT_MS = 100


class TerminalIO:
    """终端 I/O 管理器: 封装后台线程的启动与停止, 以及环形缓冲区数据的读出.

    作为 UART 外设的可选组件由 Emulator 创建并注入, 调试器在 REPL 与运行模式
    之间切换时调用 start 与 stop.
    """

    def __init__(  # noqa: PLR0913, PLR0917 — 终端会话的启动参数
        self,
        uart: UART,
        wake_event: threading.Event,
        stdio_fds: tuple[int, int] = (0, 1),
        ext_irq: Any = None,
        on_irq: Callable[[int, bool], None] | None = None,
        on_stop: Callable[[], None] | None = None,
    ) -> None:
        """stdio_fds 为 (stdin 文件描述符, stdout 文件描述符).

        on_stop 在回退后端读到 Ctrl+Q 时调用, 用于停止模拟.
        """
        self._uart = uart
        self._wake_event = wake_event
        self._stdin_fd, self._stdout_fd = stdio_fds
        self._ext_irq = ext_irq  # FfiExtIrqCtx or None
        # 设备中断注入回调 (``DeviceIrqSink``): 同步 PLIC 挂起状态并设置
        # 持久数组, 使 batch 内 Rust 内联仲裁能立即看到新到达的 UART 数据。
        # 为 None 时退化为仅置 ext_irq 通知位, 供独立使用场景。
        self._on_irq = on_irq

        # 发送环形缓冲区: 每个条目为 [hart 编号, 字节]. CPU 引擎写 tx_wr,
        # 归档线程写 tx_drain 并提交 stdout; Python 日志消费者另持 _tx_log_rd.
        self._tx = TxRing()
        self._tx_log_rd = 0
        self._tx_drain_lock = threading.Lock()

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
        self._atexit_registered = False
        self._saved_term_attrs: list | None = None

        # 控制台回显: 终端未接管 stdout 时由 UART 经该回调写出.
        if self._uart is not None:
            self._uart.set_tx_callback(self._write_stdout)

        # libtermio.so 不可用时的 Python 输入轮询后端. 两种后端都写入同一个
        # 接收环形缓冲区, 由 drain_rx 统一搬运到 UART.
        self._fallback = FallbackPoller(
            self._rx,
            self._stdin_fd,
            self._notify_rx_written,
            on_stop=on_stop,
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

    def start(self) -> bool:
        """启动后台 I/O.

        Returns:
            True: Rust 线程接管终端;
            False: 回退到 Python 轮询线程.
        """
        if self._is_running():
            return self._native_active

        # 必须先重建 eventfd, 否则线程在 poll.register(-1) 抛未捕获异常.
        if self._tx_notify_r < 0:
            self._create_notify_fds()

        # 受调试程序从 RXDATA 读出字节后由 UART 回调 drain_rx, 就地写入接收环形
        # 缓冲区中剩余的字节, 不必等守护线程被唤醒.
        if self._uart is not None:
            self._uart.set_rx_room_notifier(self.drain_rx)

        self._stop_flag.value = 0
        self._pause_flag.value = 0
        # 进入运行模式: 终端改为逐字节转发, 并丢弃运行前误敲的输入.
        self._enter_raw_mode()
        if self._uart is not None:
            self._uart.clear_rx()
        if not termio_available() or termio_attach(self._build_handle()) != 0:
            # 回退后端与被调试程序使用同一套环形缓冲区与守护线程:
            # 输入由 FallbackPoller 写入接收缓冲区, 发送归档线程负责输出.
            self._fallback.start()
            self.start_tx_archive_thread()
            self.start_rx_daemon()
            return False
        self._native_active = True
        self._uart.set_console_echo(False)
        self._uart.set_console_submit(False)
        if not self._atexit_registered:
            # 进程异常退出时恢复终端
            atexit.register(self.stop)
            self._atexit_registered = True
        self.start_tx_archive_thread()
        self.start_rx_daemon()
        return True

    def stop(self) -> None:
        """停止后台 I/O, 恢复终端属性, 读出残留数据.

        顺序敏感: Rust 线程退出前会把发送条目读出并写入 stdout, 此时
        tx_drain 追平 tx_wr. 残留条目须先在回显关闭的状态下归档日志, 最后
        才把控制台回显交还给 UART 的待发送队列, 避免重复输出.
        """
        # 先解除 UART 的槽位通知回调 — 停止受理新的 stdin 数据
        if self._uart is not None:
            self._uart.set_rx_room_notifier(None)
        # 再停接收守护线程
        self.stop_rx_daemon()
        # 再停发送归档线程; 线程退出后由 stop_tx_archive_thread 完成最后一次读出
        self.stop_tx_archive_thread()

        if termio_is_running():
            self._stop_flag.value = 1
            self._wake_event.set()
            # 唤醒阻塞在 poll(-1) 的 Rust 线程, 使其看到 stop_flag 退出 —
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
        if self._native_active:
            self._native_active = False
            self._uart.set_console_echo(True)
            self._uart.set_console_submit(True)
        self._exit_raw_mode()
        # 显式关闭全部 eventfd — 否则长进程/测试套件中会积累到 3k+ fd,
        # 触发 select() fd>=1024 的上限.
        self._close_notify_fds()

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

    def _close_notify_fds(self) -> None:
        """关闭 __init__ 中创建的四个 eventfd.

        关闭后对应属性置 -1, 故 __del__ 再次调用时不再重复关闭.
        Rust 线程持有的 fd 副本在 termio_stop() 已先行终止,
        关闭 Python 侧 fd 不会影响已退出线程.
        """
        names = (
            "_tx_notify_r",
            "_tx_notify_w",
            "_rx_notify_r",
            "_rx_notify_w",
            "_rx_drain_r",
            "_rx_drain_w",
            "_tx_stdout_fd",
        )
        closed: set[int] = set()
        for name in names:
            fd = getattr(self, name, -1)
            if fd >= 0 and fd not in closed:
                with suppress(OSError):
                    os.close(fd)
                closed.add(fd)
            setattr(self, name, -1)
        self._tx_notify_fd = -1
        self._rx_notify_fd = -1
        self._rx_drain_fd = -1
        self._tx_stdout_fd = -1

    def _create_notify_fds(self) -> None:
        """创建四个 eventfd, 置为非阻塞.

        读写两端由同一个 fd 表示; ``_r`` 与 ``_w`` 两个属性名保留给既有调用方
        与调试器诊断使用. ``stop()`` 关闭 eventfd 时把属性置为 -1, 调试器在
        REPL 与运行模式之间往返调用 ``start()`` 时必须重建.
        """
        self._tx_notify_fd = os.eventfd(0, os.EFD_NONBLOCK)
        self._rx_notify_fd = os.eventfd(0, os.EFD_NONBLOCK)
        self._rx_drain_fd = os.eventfd(0, os.EFD_NONBLOCK)
        self._tx_stdout_fd = os.eventfd(0, os.EFD_NONBLOCK)
        self._tx_notify_r = self._tx_notify_w = self._tx_notify_fd
        self._rx_notify_r = self._rx_notify_w = self._rx_notify_fd
        self._rx_drain_r = self._rx_drain_w = self._rx_drain_fd

    def __del__(self) -> None:
        """对象回收时关闭 eventfd; 未显式 stop() 的实例也在此释放描述符."""
        with suppress(Exception):
            self._close_notify_fds()

    def pause(self) -> None:
        """暂停终端线程读取 stdin; 已进入接收缓冲区的字节仍可被读出."""
        if self._native_active:
            self._pause_flag.value = 1

    def resume(self) -> None:
        """恢复终端线程读取 stdin."""
        self._pause_flag.value = 0

    @staticmethod
    def _notify_eventfd(fd: int) -> None:
        """向 eventfd 写 1 个计数, 唤醒等待方; fd 无效时忽略."""
        if fd < 0:
            return
        with suppress(OSError):
            os.write(fd, (1).to_bytes(8, "little"))

    def _notify_rx_written(self) -> None:
        """回退后端写入接收缓冲区后置通知位并唤醒消费者."""
        self._rx_notify.value = 1
        self._notify_eventfd(self._rx_notify_fd)
        self._wake_event.set()

    def _notify_rx_drained(self) -> None:
        """向接收排空 eventfd 写 1 个计数, 唤醒 Rust 线程.

        用于两种场景: (1) drain_rx 消费了环形缓冲区之后, 让 Rust 线程投递
        读取 stdin 的剩余字节; (2) stop 时唤醒阻塞在 poll 的线程, 使其看到
        stop_flag 退出.
        """
        self._notify_eventfd(self._rx_drain_fd)

    def drain_rx(self) -> bool:
        """把接收环形缓冲区的字节写入 UART 接收缓冲区.

        逐字节写入, 每字节先查 ``uart.can_rx()``; 接收缓冲区已满时停止.
        未消费的字节留在环形缓冲区, 且 ``rx_rd`` 不推进, 输入后端据此停止
        读取 stdin.

        Returns:
            True 若写入了至少一个字节.
        """
        with self._rx_drain_lock:
            return self._drain_rx_locked()

    def _drain_rx_locked(self) -> bool:
        if self._uart is None or not self._uart.can_rx():
            return False
        pending = self._rx.pending()
        if pending == 0:
            return False
        rd = self._rx.rd.value
        had_input = False
        drained = 0
        # 只消费 UART 接收缓冲区能接受的数量, 其余留在环形缓冲区等下次读出.
        for _ in range(pending):
            if not self._uart.can_rx():
                break
            self._uart.preload(bytes([self._rx.buf[rd % RX_CAP]]))
            rd = mask32(rd + 1)
            drained += 1
            had_input = True
        # 发布消费进度: Rust 据此解除反压并继续投递 stdin.
        self._rx.rd.value = rd
        if drained > 0:
            self._notify_rx_drained()
        if had_input:
            if self._on_irq is not None and self._uart._irq > 0:
                self._on_irq(self._uart._irq, self._uart.irq_asserted())
            elif self._ext_irq is not None:
                self._ext_irq.pending = 1
            self._wake_event.set()
        return had_input

    def drain_rx_feed_uart(self) -> bool:
        """读出接收环形缓冲区, 并在确认为空后清零接收通知位.

        通知位由 Rust 线程写入环形缓冲区后置 1. 清零与判空之间可能写入新
        数据, 故清零之后二次校验, 有新数据时恢复通知位, 否则 CPU 引擎的快速
        退出信号会丢失. 供调试器的空闲轮询路径调用; 普通的 ``drain_rx()``
        不清零通知位.

        Returns:
            True 若写入了至少一个字节.
        """
        had_input = self.drain_rx()
        if self._rx.pending() != 0:
            return had_input
        self._rx_notify.value = 0
        # 清零与判空之间 Rust 可能写入新数据, 二次校验后恢复通知位.
        if self._rx.pending() != 0:
            self._rx_notify.value = 1
        return had_input

    def drain_tx_logs(self) -> None:
        """把发送环形缓冲区的 (hart 编号, 字节) 条目交给 UART.

        每个字节经 ``UART.consume_tx_byte`` 记入 hart 日志与待发送队列, 由
        UART 统一非阻塞提交到标准输出. 本消费者维护独立读索引
        ``_tx_log_rd``, 不推进 Rust 线程使用的 ``tx_drain``.

        线程安全: 持有 ``_tx_drain_lock``, 允许发送归档线程与主线程并发调用.
        """
        with self._tx_drain_lock:
            self._drain_tx_logs_locked()

    def _drain_tx_logs_locked(self) -> None:
        """drain_tx_logs 的锁内实现."""
        if self._uart is None:
            return
        pending = self._tx.pending(self._tx_log_rd)
        if pending == 0:
            return
        # 消费方长时间未运行时只追赶到最近的 entry_cap 个条目, 丢弃更早的.
        if pending > self._tx.entry_cap:
            self._tx_log_rd = mask32(self._tx.wr.value - self._tx.entry_cap)
            pending = self._tx.entry_cap
        rd = self._tx_log_rd
        uart = self._uart
        for _ in range(pending):
            hid, byte = self._tx.entry(rd)
            uart.consume_tx_byte(hid, byte)
            rd = mask32(rd + 1)
        self._tx_log_rd = rd
        uart.flush_tx_pending()

    def start_tx_archive_thread(self) -> None:
        """启动发送归档线程: 事件驱动地把发送缓冲区写入 hart 日志."""
        if self._tx_archive_running or self._tx_notify_r < 0:
            return
        self._tx_archive_running = True
        self._tx_archive_thread = threading.Thread(
            target=self._tx_archive_loop,
            daemon=True,
        )
        self._tx_archive_thread.start()

    def stop_tx_archive_thread(self) -> None:
        """停止发送归档线程, 最终读出残留数据."""
        self._tx_archive_running = False
        self._notify_eventfd(self._tx_notify_fd)
        if self._tx_archive_thread is not None:
            self._tx_archive_thread.join(timeout=1.0)
            self._tx_archive_thread = None
        self.drain_tx_logs()

    def _drain_notify_fd(self, notify_fd: int) -> bool:
        """非阻塞读出 eventfd 的累计计数.

        返回 ``False`` 表示 fd 已失效, 调用方应停止 poll.
        """
        if notify_fd < 0:
            return False
        try:
            while True:
                os.read(notify_fd, 8)
        except BlockingIOError:
            return True
        except OSError:
            return False
        return False

    def _tx_archive_loop(self) -> None:
        """发送归档线程入口: 等待 eventfd 后读出发送环形缓冲区.

        引擎每写入一个条目后增加 eventfd 的计数. 等待上限取
        ``TX_ARCHIVE_WAIT_MS``, 超时后仍读出一次: 通知或调度延迟不得使输出
        只能等到下一次 MMIO 退出才提交. 等待通知用 select.poll, 因为 select()
        不能监视编号不小于 1024 的 fd.
        """
        notify_fd = self._tx_notify_fd
        if notify_fd < 0:
            return
        poll = select.poll()
        poll.register(notify_fd, select.POLLIN)
        while self._tx_archive_running:
            try:
                ready = poll.poll(TX_ARCHIVE_WAIT_MS)
            except ValueError, OSError:
                break
            if not self._tx_archive_running:
                break
            if ready:
                self._drain_notify_fd(notify_fd)
            self.drain_tx_logs()

    def start_tx_drain_thread(self) -> None:
        """启动发送排空线程: 阻塞等待通知后把发送条目交给 UART."""
        if self._tx_drain_running or self._tx_notify_r < 0:
            # eventfd 已被 stop() 关闭且未重建: 线程启动即抛 ValueError, 不启动.
            return
        self._tx_drain_running = True
        self._tx_drain_thread = threading.Thread(
            target=self._tx_drain_loop,
            daemon=True,
        )
        self._tx_drain_thread.start()

    def stop_tx_drain_thread(self) -> None:
        """停止发送排空线程, 并最终读出残留数据."""
        self._tx_drain_running = False
        self._notify_eventfd(self._tx_notify_fd)
        if self._tx_drain_thread is not None:
            self._tx_drain_thread.join(timeout=1.0)
            self._tx_drain_thread = None
        self.drain_tx_logs()

    def _tx_drain_loop(self) -> None:
        """发送排空线程入口: 阻塞等待通知, 随后把发送条目交给 UART.

        Rust 每写一个发送条目后向 _tx_notify_fd 增加 1 个计数, poll 唤醒后
        由 drain_tx_logs 提交 stdout. 等待通知用 poll.
        """
        notify_r = self._tx_notify_r
        if notify_r < 0:
            # eventfd 已被 stop() 关闭, 无法 poll
            return
        poll = select.poll()
        poll.register(notify_r, select.POLLIN)
        while self._tx_drain_running:
            try:
                # 阻塞等待通知, 无 fd 上限. 返回值不查: timeout=-1 时 poll
                # 只会因注册 fd 就绪/POLLHUP 返回, 不会返回空列表; 就绪后
                # 无论事件类型一律走下方排空.
                poll.poll(-1)
            except ValueError, OSError:
                break
            if not self._tx_drain_running or not self._drain_notify_fd(
                notify_r
            ):
                # 写端已关闭, 退出线程, 避免无限忙转
                break
            # 发送条目 -> UART 回调 -> stdout
            self.drain_tx_logs()

    def start_rx_daemon(self) -> None:
        """启动接收守护线程: 持续把接收环形缓冲区的字节写入 UART.

        Rust 线程把 stdin 写入接收环形缓冲区后增加接收通知 eventfd 的计数,
        守护线程被唤醒后调用 drain_rx 写入 UART 接收缓冲区并置位中断. 指令
        执行循环不参与数据搬运.
        """
        if (
            self._rx_daemon_running
            or self._stdin_fd < 0
            or self._rx_notify_r < 0
        ):
            # 测试环境给出的是占位文件描述符, 或 eventfd 已被 stop() 关闭
            # 且未重建: 无法 poll.
            return
        self._rx_daemon_running = True
        self._rx_daemon_thread = threading.Thread(
            target=self._rx_daemon_loop,
            daemon=True,
        )
        self._rx_daemon_thread.start()

    def stop_rx_daemon(self) -> None:
        """停止接收守护线程, 最后排空一次剩余的字节."""
        self._rx_daemon_running = False
        self._notify_eventfd(self._rx_notify_fd)
        if self._rx_daemon_thread:
            self._rx_daemon_thread.join(timeout=1.0)
            self._rx_daemon_thread = None
        self.drain_rx()

    def _rx_daemon_tick(
        self,
        notify_r: int,
        poll: select.poll,
        timeout_ms: int = -1,
    ) -> bool:
        """单次接收守护线程迭代: 等待 eventfd, 随后写入 UART 接收缓冲区.

        eventfd 就绪时读出累计计数并置位唤醒事件, 随后由 drain_rx 搬运字节.
        Rust 线程识别 Ctrl+Q 时同样增加该计数, 该路径不写环形缓冲区, 唤醒
        事件因此不依赖 drain_rx 的结果.

        Args:
            notify_r: 接收通知 eventfd.
            poll: 已注册 notify_r 的 select.poll 实例.
            timeout_ms: 等待毫秒数, -1 表示不设上限.

        Returns:
            False: eventfd 已失效, 调用方应停止 poll 该 fd.
        """
        try:
            ready = poll.poll(timeout_ms)
        except ValueError, OSError:
            return False
        if ready:
            if not self._drain_notify_fd(notify_r):
                return False  # fd 已失效: 停止 poll 该 fd
            self._wake_event.set()
        self.drain_rx()
        return True

    def _rx_daemon_loop(self) -> None:
        """接收守护线程入口: 循环调用 _rx_daemon_tick, 直到 eventfd 失效.

        Rust 线程写入接收环形缓冲区后增加 eventfd 计数, poll 随即返回, 由
        drain_rx 把字节写入 UART 接收缓冲区.
        """
        notify_r = self._rx_notify_r
        if notify_r < 0:
            return  # fd 已由 stop() 关闭, 无法 poll
        poll = select.poll()
        poll.register(notify_r, select.POLLIN)
        while self._rx_daemon_running:
            if not self._rx_daemon_tick(notify_r, poll):
                break

    def _build_handle(self) -> TermIoHandle:
        """构建传给 ``terminal_io_start`` 的 FFI 结构体.

        指针字段指向本实例的 ctypes 缓冲区; Rust 侧在调用返回前复制全部
        字段, 结构体本身无需长期存活.
        """
        h = TermIoHandle()
        h.stdin_fd = self._stdin_fd
        h.stdout_fd = self._stdout_fd
        h.rx_buf = ctypes.addressof(self._rx.buf) or 0
        h.rx_cap = self._rx.capacity
        h.rx_wr = ctypes.addressof(self._rx.wr)
        h.rx_rd = ctypes.addressof(self._rx.rd)
        h.tx_buf = ctypes.addressof(self._tx.buf) or 0
        h.tx_cap = self._tx.entry_cap
        h.tx_wr = ctypes.addressof(self._tx.wr)
        h.tx_drain = ctypes.addressof(self._tx.drain)
        h.stop_flag = ctypes.addressof(self._stop_flag)
        h.pause_flag = ctypes.addressof(self._pause_flag)
        h.rx_notify = ctypes.addressof(self._rx_notify)
        h.rx_notify_fd = self._rx_notify_w
        h.rx_drain_fd = self._rx_drain_r
        h.tx_stdout_fd = self._tx_stdout_fd
        return h

    def _is_running(self) -> bool:
        """后台 I/O 是否已启动."""
        return termio_is_running() or self._fallback.is_running
