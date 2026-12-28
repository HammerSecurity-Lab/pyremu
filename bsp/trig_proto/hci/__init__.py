#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
"""HCI over H4 串口与帧级链路之间的端点接线."""

from __future__ import annotations

from collections.abc import Callable
import weakref

from pyremu.emulator import Emulator
from pyremu.peripheral.link import LinkClientBackend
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

    def wait_link_pending(self, count: int, timeout: float) -> bool:
        """等待到达链路的帧数达到 count."""
        return self._backend.wait_pending(count, timeout)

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
    return HciSerialLink(
        port,
        link,
        controller,
        wake=emu.request_host_service,
    )


__all__ = ["HciSerialLink", "attach_hci_serial"]
