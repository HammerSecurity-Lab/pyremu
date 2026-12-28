#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""串行外设串口的加速执行操作与引擎上下文.

发送方向由引擎把 TXDATA 写入发送环形缓冲区, 执行线程调用 :meth:`drain_tx`
成批取出; 接收方向由 :meth:`feed` 把链路到达的字节写入接收环形缓冲区, 引擎
从 RXDATA 读出时同步 PLIC 电平. 两个方向共用同一套环形缓冲区布局.
"""

from __future__ import annotations

from contextlib import suppress
import ctypes
import os
import struct
import threading
from typing import Any
import weakref

from pyremu.basic_types import IntPair
from pyremu.lib import defs_gen, loaded_lib
from pyremu.utils.mask import mask32
from pyremu.utils.wrapper import weak_callback

# 引擎侧的设备类别, 与 Rust 的 FFI_DEV_KIND_* 一致.
FFI_DEV_KIND_SERIAL = 5

# 接收与发送环形缓冲区的字节容量, 取 2 的幂.
SERIAL_RX_CAP = 0x40000
SERIAL_TX_CAP = 0x40000


class SerialPortInfo:
    """串行外设串口的双向环形缓冲区与引擎上下文.

    生产者与消费者各自推进一个索引, 共享缓冲区不加锁.
    """

    kind = FFI_DEV_KIND_SERIAL

    def __init__(
        self,
        port,
        ext_irq: Any,
        wake,
    ) -> None:
        self._port_ref = weakref.ref(port)
        self._plic, self._irq = port.irq_route
        self._ext_irq = ext_irq
        self._wake = weak_callback(wake)
        self._feed_lock = threading.Lock()
        self._tx_lock = threading.Lock()
        self._running = False
        self._tx_thread: threading.Thread | None = None
        self._tx_notify_fd = os.eventfd(0, os.EFD_CLOEXEC)

        self._rx_buf = (ctypes.c_uint8 * SERIAL_RX_CAP)()
        self._rx_wr = ctypes.c_uint32(0)
        self._rx_rd = ctypes.c_uint32(0)
        self._tx_buf = (ctypes.c_uint8 * SERIAL_TX_CAP)()
        self._tx_wr = ctypes.c_uint32(0)
        self._tx_rd = ctypes.c_uint32(0)

        txctrl, rxctrl, ie, div = port.register_state()
        ctx = defs_gen.FfiSerialCtx()
        ctx.base = port.base_addr
        ctx.tx.buf = ctypes.addressof(self._tx_buf)
        ctx.tx.cap = SERIAL_TX_CAP
        ctx.tx.wr = ctypes.addressof(self._tx_wr)
        ctx.tx.rd = ctypes.addressof(self._tx_rd)
        ctx.tx.ctrl = txctrl
        ctx.rx.buf = ctypes.addressof(self._rx_buf)
        ctx.rx.cap = SERIAL_RX_CAP
        ctx.rx.wr = ctypes.addressof(self._rx_wr)
        ctx.rx.rd = ctypes.addressof(self._rx_rd)
        ctx.rx.ctrl = rxctrl
        ctx.ie = ie
        ctx.div = div
        ctx.irq = self._irq
        ctx.ext_irq = ctypes.addressof(ext_irq)
        ctx.tx_notify_fd = self._tx_notify_fd
        self.ctx = ctx

    @property
    def base(self) -> int:
        return self.ctx.base

    def build_ffi(self, plic_ctx: int) -> IntPair | None:
        """登记到设备表时返回上下文地址与 MMIO 基址, 并绑定 PLIC 上下文."""
        self.ctx.plic = plic_ctx
        if self.ctx.base == 0:
            return None
        return ctypes.addressof(self.ctx), self.ctx.base

    def after_run(self) -> None:
        """一轮加速执行结束后取出发送字节, 并恢复接收投递."""
        self.drain_tx()
        self.pump_rx_room()

    def has_pending_event(self) -> bool:
        """接收环形缓冲区中是否有待读出的字节."""
        return self.rx_pending()

    def attach(self) -> None:
        """把接收入口接到串口, 并启动发送排空线程."""
        port = self._port_ref()
        if port is not None:
            port.set_rx_handler(self.feed)
            port.set_state_backend(self)
        if self._running:
            return
        self._running = True
        self._tx_thread = threading.Thread(
            target=self._drain_tx_loop,
            name="serial-tx",
            daemon=True,
        )
        self._tx_thread.start()

    def detach(self) -> None:
        """解除接收入口并停止发送排空线程."""
        port = self._port_ref()
        if port is not None:
            port.set_rx_handler(None)
        self.stop()

    def stop(self) -> None:
        """停止发送排空线程并关闭通知文件描述符."""
        port = self._port_ref()
        if port is not None:
            port.set_state_backend(None)
        is_running = self._running
        self._running = False
        if is_running:
            with suppress(OSError):
                os.write(self._tx_notify_fd, struct.pack("Q", 1))
        if self._tx_thread is not None:
            self._tx_thread.join(timeout=2.0)
            self._tx_thread = None
        if self._tx_notify_fd >= 0:
            with suppress(OSError):
                os.close(self._tx_notify_fd)
            self._tx_notify_fd = -1
            self.ctx.tx_notify_fd = -1

    def _drain_tx_loop(self) -> None:
        """等待引擎的发送通知并成批取走发送字节.

        取走期间引擎可能继续写入; 此时环形缓冲区并未由空变为非空, 不会再有
        通知, 故每次取出后继续检查剩余字节.
        """
        while self._running:
            with suppress(OSError):
                os.read(self._tx_notify_fd, 8)
            while self._running and self._tx_pending():
                self.drain_tx()
            if self._running:
                self.pump_rx_room()

    def _tx_pending(self) -> bool:
        """发送环形缓冲区中是否还有待取出的字节."""
        return mask32(self._tx_wr.value - self._tx_rd.value) != 0

    def feed(self, data: bytes) -> int:
        """把链路到达的字节写入接收环形缓冲区, 返回接受的字节数.

        缓冲区剩余空间不足时只接受一部分; 调用方保留其余字节, 在槽位空出后
        重新投递.
        """
        if not data:
            return 0
        with self._feed_lock:
            wr = self._rx_wr.value
            rd = self._rx_rd.value
            used = mask32(wr - rd)
            free = SERIAL_RX_CAP - 1 - used
            if free <= 0:
                return 0
            take = min(len(data), free)
            start = wr % SERIAL_RX_CAP
            first = min(take, SERIAL_RX_CAP - start)
            self._rx_buf[start : start + first] = data[:first]
            if take > first:
                self._rx_buf[: take - first] = data[first:take]
            self._rx_wr.value = mask32(wr + take)
            self._publish_irq()
        return take

    def drain_tx(self) -> None:
        """取出引擎写入的发送字节并交给串口的发送字节接收者."""
        with self._tx_lock:
            rd = self._tx_rd.value
            pending = mask32(self._tx_wr.value - rd)
            if pending == 0:
                return
            take = min(pending, SERIAL_TX_CAP - 1)
            start = rd % SERIAL_TX_CAP
            first = min(take, SERIAL_TX_CAP - start)
            data = bytes(self._tx_buf[start : start + first])
            if take > first:
                data += bytes(self._tx_buf[: take - first])
            self._tx_rd.value = mask32(rd + take)
        port = self._port_ref()
        if port is not None:
            port.deliver_guest_tx(data)

    def pump_rx_room(self) -> None:
        """接收缓冲区出现空位时通知串口的上层继续投递."""
        used = mask32(self._rx_wr.value - self._rx_rd.value)
        if used >= SERIAL_RX_CAP - 1:
            return
        port = self._port_ref()
        if port is not None:
            port.notify_rx_room()

    def rx_pending(self) -> bool:
        """接收环形缓冲区中是否有待读出的字节."""
        return mask32(self._rx_wr.value - self._rx_rd.value) != 0

    def snapshot_port_state(self) -> dict:
        """导出引擎上下文中的寄存器与接收缓冲区内容."""
        with self._feed_lock:
            rd = self._rx_rd.value
            pending = mask32(self._rx_wr.value - rd)
            rx_fifo: list[int] = []
            if pending:
                start = rd % SERIAL_RX_CAP
                first = min(pending, SERIAL_RX_CAP - start)
                rx_fifo.extend(self._rx_buf[start : start + first])
                if pending > first:
                    rx_fifo.extend(self._rx_buf[: pending - first])
            return {
                "txctrl": int(self.ctx.tx.ctrl),
                "rxctrl": int(self.ctx.rx.ctrl),
                "ie": int(self.ctx.ie),
                "div": int(self.ctx.div),
                "rx_fifo": rx_fifo,
            }

    def restore_port_state(self, state: dict) -> None:
        """恢复引擎上下文中的寄存器与接收缓冲区内容."""
        data = bytes(int(value) & 0xFF for value in state["rx_fifo"])
        take = min(len(data), SERIAL_RX_CAP - 1)
        with self._feed_lock:
            self.ctx.tx.ctrl = int(state["txctrl"])
            self.ctx.rx.ctrl = int(state["rxctrl"])
            self.ctx.ie = int(state["ie"])
            self.ctx.div = int(state["div"])
            if take:
                self._rx_buf[:take] = data[:take]
            self._rx_rd.value = 0
            self._rx_wr.value = take

    def sync_regs_from_port(self) -> None:
        """把 Python 侧的寄存器副本写入引擎上下文."""
        port = self._port_ref()
        if port is None:
            return
        txctrl, rxctrl, ie, div = port.register_state()
        self.ctx.tx.ctrl = txctrl
        self.ctx.rx.ctrl = rxctrl
        self.ctx.ie = ie
        self.ctx.div = div

    def clear_rx(self) -> None:
        """丢弃接收环形缓冲区中尚未读出的字节."""
        with self._feed_lock:
            self._rx_rd.value = self._rx_wr.value

    def _publish_irq(self) -> None:
        """按 IP 与 IE 的按位与结果同步 PLIC 与宿主事件."""
        is_asserted = self._is_asserted()
        if self._plic is not None and self._irq > 0:
            self._plic.set_irq(self._irq, is_asserted)
        if not is_asserted:
            return
        self._ext_irq.pending = 1
        lib = loaded_lib()
        if lib is not None:
            lib.native_kick_harts()
        if self._wake is not None:
            self._wake()

    def _is_asserted(self) -> bool:
        ip = 0
        if ((self.ctx.tx.ctrl >> 16) & 0x7) > 0:
            ip |= 1
        rxcnt = (self.ctx.rx.ctrl >> 16) & 0x7
        if mask32(self._rx_wr.value - self._rx_rd.value) > rxcnt:
            ip |= 1 << 1
        return (self.ctx.ie & ip) != 0
