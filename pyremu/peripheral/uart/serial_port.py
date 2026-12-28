#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""串行外设串口: 与宿主侧字节流对端相连的 UART 通道.

该串口不承担控制台: 发送字节交给对端后端, 接收字节由后端经 ``preload()``
写入. 寄存器布局与中断行为与 :class:`pyremu.peripheral.uart.UART` 相同.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Protocol

from pyremu.basic_types import IntQuad
from pyremu.peripheral.consts import IrqRoute
from pyremu.peripheral.consts.uart import SERIAL_PORT_IRQ
from pyremu.peripheral.uart.device import UART, UARTModel
from pyremu.utils.wrapper import weak_callback


class LinkPollable(Protocol):
    """由执行循环排空到达帧的链路后端."""

    def drain_rx(self, max_frames: int = 0) -> int: ...


class SerialPortStateBackend(Protocol):
    """串行外设串口的寄存器与接收缓冲区状态存储."""

    def snapshot_port_state(self) -> dict: ...

    def restore_port_state(self, state: dict) -> None: ...


class SerialPortUART(UART):
    """与串行外设对端交换字节的串口.

    ``tx_sink`` 接收每个发送字节; 未设置或对端已回收时丢弃发送字节. 对端经
    ``preload()`` 向接收缓冲区写入字节, 由 ``set_rx_room_notifier()`` 在缓冲区
    空出槽位时恢复投递.
    """

    def __init__(
        self,
        base: int,
        size: int = 0x1000,
        plic=None,
        irq: int = 0,
        tx_sink: Callable[[int], None] | None = None,
    ) -> None:
        super().__init__(base=base, size=size, plic=plic, irq=irq)
        self._tx_sink = weak_callback(tx_sink)
        self._tx_chunk_sink: Callable[[bytes], None] | None = None
        self._rx_handler: Callable[[bytes], int] | None = None
        self._link_backend: LinkPollable | None = None
        self._state_backend: SerialPortStateBackend | None = None

    def set_link_backend(
        self,
        backend: LinkPollable | None,
    ) -> None:
        """设置由执行循环排空的链路后端; 取 None 解除绑定."""
        self._link_backend = backend

    def drain_link_rx(self, max_frames: int = 0) -> int:
        """把链路到达帧投递到对端适配器."""
        backend = self._link_backend
        if backend is None:
            return 0
        return backend.drain_rx(max_frames)

    def set_tx_sink(
        self,
        sink: Callable[[int], None] | None,
    ) -> None:
        """设置发送字节的接收者; 取 None 解除绑定."""
        self._tx_sink = weak_callback(sink)

    def set_tx_chunk_sink(
        self,
        sink: Callable[[bytes], None] | None,
    ) -> None:
        """设置成批发送字节的接收者; 取 None 解除绑定."""
        self._tx_chunk_sink = weak_callback(sink)

    def set_rx_handler(
        self,
        handler: Callable[[bytes], int] | None,
    ) -> None:
        """设置接收字节的写入入口; 取 None 恢复 Python 接收缓冲区."""
        self._rx_handler = handler

    def set_state_backend(
        self,
        backend: SerialPortStateBackend | None,
    ) -> None:
        """设置寄存器与接收缓冲区的状态存储; 取 None 使用 Python 侧状态."""
        self._state_backend = backend

    def snapshot_state(self) -> dict:
        """导出寄存器与接收缓冲区状态."""
        backend = self._state_backend
        if backend is not None:
            return backend.snapshot_port_state()
        return super().snapshot_state()

    def restore_state(self, state: dict) -> None:
        """恢复寄存器与接收缓冲区状态."""
        backend = self._state_backend
        if backend is not None:
            backend.restore_port_state(state)
            return
        super().restore_state(state)

    @property
    def irq_route(self) -> IrqRoute:
        """中断控制器与中断源编号."""
        return self._plic, self._irq

    def register_state(self) -> IntQuad:
        """寄存器副本: TXCTRL、RXCTRL、IE 与 DIV."""
        return self._txctrl, self._rxctrl, self._ie, self._div

    def deliver_guest_tx(self, data: bytes) -> None:
        """把引擎取出的发送字节交给对端; 成批接收者优先."""
        if not data:
            return
        sink = self._tx_chunk_sink
        if sink is not None:
            sink(data)
            return
        byte_sink = self._tx_sink
        if byte_sink is not None:
            for byte in data:
                byte_sink(byte)

    def notify_rx_room(self) -> None:
        """接收缓冲区空出槽位时通知上层继续投递."""
        self._accept_input()

    def preload(self, data: bytes) -> int:
        """向接收缓冲区预填入字节; 已设置接收入口时交给该入口."""
        handler = self._rx_handler
        if handler is not None:
            return handler(data)
        return super().preload(data)

    def _accept_tx_byte(
        self,
        hart_id: int | None,
        val: int,
        submit: bool = True,
    ) -> None:
        """记录发送字节后交给对端, 不提交控制台."""
        super()._accept_tx_byte(hart_id, val, submit=False)
        sink = self._tx_sink
        if sink is not None:
            sink(val)


class SerialPortModel(UARTModel):
    """串行外设串口的模型."""

    name = "serial_port"
    description = "与宿主侧字节流对端相连的串口"

    def __init__(self) -> None:
        super().__init__(int(SERIAL_PORT_IRQ))
