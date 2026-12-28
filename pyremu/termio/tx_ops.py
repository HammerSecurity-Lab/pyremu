#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
"""发送环形缓冲区的归档与排空线程."""

from __future__ import annotations

import select
import threading

from pyremu.utils.mask import mask32

# 发送归档线程的最长等待. 通知丢失或调度延迟时仍按该间隔读出一次,
# 不把输出推迟到下一次 MMIO 退出.
TX_ARCHIVE_WAIT_MS = 100


class TxOps:
    """把发送环形缓冲区的条目交给 UART 与控制台."""

    def drain_tx_logs(self) -> None:
        """把发送环形缓冲区的 (hart 编号, 字节) 条目交给 UART.

        每个字节经 ``UART.consume_tx_byte`` 记入 hart 日志与待发送队列, 由
        UART 统一非阻塞提交到标准输出. 本消费者维护独立读索引
        ``_tx_log_rd``, 不推进 Rust 线程使用的 ``tx_drain``.

        线程安全: 持有 ``_tx_drain_lock``, 允许发送归档线程与主线程并发调用.
        """
        with self._tx_drain_lock:
            self._drain_tx_logs_locked()

    def wait_tx_log_drained(self, timeout: float) -> bool:
        """等待日志消费者追平当前写入位置."""
        target = self._tx.wr.value
        with self._tx_drain_lock:
            return self._tx_drain_lock.wait_for(
                lambda: self._tx_log_rd == target,
                timeout,
            )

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
            uart.consume_tx_byte(hid, byte, flush=False)
            rd = mask32(rd + 1)
        self._tx_log_rd = rd
        uart.flush_tx_pending()
        self._tx_drain_lock.notify_all()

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
            self._refresh_terminal_size()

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
