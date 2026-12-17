#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
"""端点侧的协议设备接线: HCI over H4 串口与 SPI 射频.

链路到达帧由 ``LinkClientBackend`` 的后台线程读入队列, 执行循环在指令边界
调用设备的 ``drain_link_rx`` 投递; 设备发送的帧在调用线程内写入链路.
"""

from __future__ import annotations

from collections.abc import Callable
import weakref

from pyremu.emulator import Emulator
from pyremu.peripheral.link import LinkClientBackend
from pyremu.peripheral.spi import SpiMaster
from pyremu.peripheral.spi.at86rf230 import At86rf230
from pyremu.peripheral.uart import SerialPortUART
from pyremu.peripheral.uart.hci import HciDevice
from pyremu.proto_diff.protocols.ble.controller import MinimalController
from pyremu.sock.net_link import NetLink
from pyremu.utils.wrapper import weak_callback


class HciSerialLink:
    """HCI over H4 串口与帧级链路之间的接线.

    客机写入串口的字节经 H4 重组后交给控制器; 控制器产生的命令完成事件与
    ACL 数据写回串口接收缓冲区, 发往链路的 ACL 数据写入链路.
    """

    def __init__(
        self,
        port: SerialPortUART,
        link: NetLink,
        controller: MinimalController,
        *,
        wake: Callable[[], None] | None = None,
    ) -> None:
        self._port_ref = weakref.ref(port)
        self._hci = HciDevice(controller)
        self._pending = bytearray()
        self._backend = LinkClientBackend(
            link,
            wake=wake,
            deliver=weak_callback(self._on_link_frame),
        )
        port.set_tx_sink(self._on_guest_byte)
        port.set_tx_chunk_sink(self._on_guest_chunk)
        port.set_link_backend(self)

    def _on_guest_byte(self, byte: int) -> None:
        self._hci.feed_guest(bytes((byte,)))
        self._flush()

    def _on_guest_chunk(self, data: bytes) -> None:
        self._hci.feed_guest(data)
        self._flush()

    def _on_link_frame(self, frame: bytes) -> None:
        self._hci.feed_link(frame)
        self._flush()

    def _flush(self) -> None:
        for frame in self._hci.drain_link():
            self._backend.transmit(frame)
        self._queue_guest(self._hci.drain_guest())

    def _queue_guest(self, data: bytes) -> None:
        if not data:
            return
        self._pending.extend(data)
        self._flush_pending()

    def _flush_pending(self) -> None:
        port = self._port_ref()
        if port is None or not self._pending:
            return
        accepted = port.preload(bytes(self._pending))
        if accepted:
            del self._pending[:accepted]
        if self._pending:
            port.set_rx_room_notifier(self._flush_pending)

    def drain_rx(self, max_frames: int = 0) -> int:
        """把链路到达帧投递到 HCI 控制器."""
        return self._backend.drain_rx(max_frames)

    def stop(self) -> None:
        """停止接收线程、解绑串口并关闭链路."""
        port = self._port_ref()
        if port is not None:
            port.set_tx_sink(None)
            port.set_tx_chunk_sink(None)
            port.set_link_backend(None)
            port.set_rx_room_notifier(None)
        self._pending.clear()
        self._backend.stop()


def attach_hci_serial(
    emu: Emulator,
    link: NetLink,
    controller: MinimalController,
) -> HciSerialLink:
    """把帧级链路接入串行外设串口."""
    port = emu.peripherals.get("serial")
    if not isinstance(port, SerialPortUART):
        raise RuntimeError("串行外设串口未注册")
    return HciSerialLink(port, link, controller, wake=emu.request_host_service)


def attach_radio(
    emu: Emulator,
    link: NetLink,
    cs: int = 0,
) -> LinkClientBackend:
    """把帧级链路接入 SPI 片选上的 AT86RF230."""
    spi = emu.peripherals.get("spi")
    if not isinstance(spi, SpiMaster):
        raise RuntimeError("SPI 主控制器未注册")
    radio = spi.slave(cs)
    if not isinstance(radio, At86rf230):
        raise RuntimeError(f"片选 {cs} 上没有 AT86RF230")
    backend = LinkClientBackend(link, wake=emu.request_host_service)
    backend.bind(radio)
    radio.set_transmit(backend.transmit)
    spi.set_link_backend(backend)
    return backend
