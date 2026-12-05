#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""libtermio.so 不可用时的 Python 输入后端.

以固定间隔轮询 stdin, 把读到的字节经 ``translate_host_keys`` 转换后写入接收
环形缓冲区; 消费与反压由 ``TerminalIO.drain_rx`` 统一处理, 与 Rust 后端一致.
本后端只读取 stdin: 终端属性由调试器设置, 发送方向的提交由发送归档线程负责.
"""

from __future__ import annotations

from collections.abc import Callable
import os
import select
import threading

from pyremu.termio.keys import translate_host_keys
from pyremu.termio.rings import ByteRing
from pyremu.utils.mask import mask32
from pyremu.utils.wrapper import weak_callback


class FallbackPoller:
    """轮询 stdin 并把字节写入接收环形缓冲区的后台线程."""

    def __init__(
        self,
        ring: ByteRing,
        stdin_fd: int,
        notify_input: Callable[[], None],
        on_stop: Callable[[], None] | None = None,
        interval_ms: int = 20,
    ) -> None:
        self._ring = ring
        self._stdin_fd = stdin_fd
        # 绑定方法以弱引用保存: 后端不得阻止其所属对象被回收.
        self._notify_input = weak_callback(notify_input)
        self._on_stop = weak_callback(on_stop)
        self._interval_ms = interval_ms
        self._running = False
        self._thread: threading.Thread | None = None

    @property
    def is_running(self) -> bool:
        """线程是否仍在运行."""
        return (
            self._running
            and self._thread is not None
            and self._thread.is_alive()
        )

    def start(self) -> None:
        """启动轮询线程; stdin 已关闭时不启动."""
        if self._stdin_fd < 0 or self.is_running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self, join_timeout: float = 1.0) -> None:
        """停止轮询线程并等待其退出."""
        self._running = False
        if self._thread is not None:
            self._thread.join(timeout=join_timeout)
            self._thread = None

    def _loop(self) -> None:
        """轮询循环: 有输入时写入环形缓冲区, 直到 stdin 结束或出错."""
        if self._stdin_fd < 0:
            return
        poll = select.poll()
        poll.register(self._stdin_fd, select.POLLIN)
        while self._running:
            try:
                ready = poll.poll(self._interval_ms)
            except ValueError, OSError:
                break
            if not self._running:
                break
            if ready and not self._read_chunk():
                break

    def _notify_stop(self) -> None:
        """调用停止回调; 其所属对象已被回收时不调用."""
        if self._on_stop is not None:
            self._on_stop()

    def _read_chunk(self) -> bool:
        """读一块 stdin 写入环形缓冲区; 读到空数据或出错时返回 False.

        环形缓冲区没有空位时不读取 stdin, 由消费方推进读索引之后自然恢复.
        """
        free = self._ring.capacity - self._ring.pending()
        if free <= 0:
            return True
        try:
            data = os.read(self._stdin_fd, min(4096, free))
        except OSError, ValueError:
            return False
        if not data:
            return False
        # Ctrl+Q 停止模拟: 只交付它之前的字节, 并结束本线程.
        stop_at = data.find(b"\x11")
        if stop_at >= 0:
            self._notify_stop()
            self._running = False
            data = data[:stop_at]
            if not data:
                return False
        wr = self._ring.wr.value
        for byte in translate_host_keys(data):
            self._ring.buf[wr % self._ring.capacity] = byte
            wr = mask32(wr + 1)
        self._ring.wr.value = wr
        self._notify_input()
        return True
