#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
"""接收环形缓冲区到 UART 的搬运与接收守护线程."""

from __future__ import annotations

import select
import threading

from pyremu.termio.rings import RX_CAP
from pyremu.utils.mask import mask32


class RxOps:
    """把接收环形缓冲区的字节写入 UART 接收路径."""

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
