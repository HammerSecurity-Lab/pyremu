#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
"""终端 I/O 的 eventfd 通知与描述符生命周期."""

from __future__ import annotations

from contextlib import suppress
import os


class NotifyOps:
    """创建与关闭通知 eventfd, 以及接收侧的通知位维护."""

    _tx_notify_fd = -1
    _rx_notify_fd = -1
    _rx_drain_fd = -1
    _tx_stdout_fd = -1
    _tx_notify_r = -1
    _tx_notify_w = -1
    _rx_notify_r = -1
    _rx_notify_w = -1
    _rx_drain_r = -1
    _rx_drain_w = -1

    def _close_notify_fds(self) -> None:
        """关闭 __init__ 中创建的四个 eventfd.

        关闭后对应属性置 -1, 故 __del__ 再次调用时不再重复关闭.
        Rust 线程持有的 fd 副本在 termio_stop() 已先行终止,
        关闭 Python 侧 fd 不会影响已退出线程.
        """
        fds = (
            self._tx_notify_fd,
            self._rx_notify_fd,
            self._rx_drain_fd,
            self._tx_stdout_fd,
            self._tx_notify_r,
            self._tx_notify_w,
            self._rx_notify_r,
            self._rx_notify_w,
            self._rx_drain_r,
            self._rx_drain_w,
        )
        closed: set[int] = set()
        for fd in fds:
            if fd >= 0 and fd not in closed:
                with suppress(OSError):
                    os.close(fd)
                closed.add(fd)
        self._tx_notify_fd = self._rx_notify_fd = -1
        self._rx_drain_fd = self._tx_stdout_fd = -1
        self._tx_notify_r = self._tx_notify_w = -1
        self._rx_notify_r = self._rx_notify_w = -1
        self._rx_drain_r = self._rx_drain_w = -1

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
