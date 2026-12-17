#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""帧级链路与 virtio-net 可替换后端的测试.

覆盖:
- 帧级套接字的收发与长度校验
- 链路后端的发送、接收队列与排空
- 后端只持有设备弱引用
- 设备替换后端、执行循环排空入口与停止
"""

from __future__ import annotations

import gc
import queue
import socket
import time

import pytest

from pyremu.peripheral.assembly import DeviceSet
from pyremu.peripheral.link import LinkClientBackend
from pyremu.peripheral.virtio.net import VirtIONet
from pyremu.platform import PlatformConfig
from pyremu.sock.net_link import (
    MAX_LINK_FRAME,
    NetLink,
    SocketNetLink,
)


class FakeLink(NetLink):
    """内存链路: 记录发送帧, 从队列读取到达帧."""

    def __init__(self) -> None:
        self.sent: list[bytes] = []
        self.incoming: queue.Queue[bytes] = queue.Queue()
        self.is_closed = False

    def send(self, frame: bytes) -> None:
        self.sent.append(frame)

    def receive(self, timeout: float) -> bytes | None:
        try:
            return self.incoming.get(timeout=timeout)
        except queue.Empty:
            return None

    def close(self) -> None:
        self.is_closed = True


class FakeDevice:
    """只记录到达帧的设备."""

    def __init__(self) -> None:
        self.frames: list[bytes] = []

    def deliver_frame(self, frame: bytes) -> None:
        self.frames.append(frame)


def _wait_until(predicate, timeout: float = 2.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


def test_link_backend_sends_frame() -> None:
    link = FakeLink()
    backend = LinkClientBackend(link)
    backend.transmit(b"tx-frame")
    backend.stop()
    assert link.sent == [b"tx-frame"]
    assert link.is_closed


def test_link_backend_drains_received_frames() -> None:
    link = FakeLink()
    device = FakeDevice()
    backend = LinkClientBackend(link)
    backend.bind(device)
    link.incoming.put(b"first")
    link.incoming.put(b"second")
    assert _wait_until(lambda: backend.pending == 2)
    assert backend.drain_rx() == 2
    assert device.frames == [b"first", b"second"]
    assert backend.pending == 0
    backend.stop()


def test_link_backend_keeps_device_weak() -> None:
    link = FakeLink()
    device = FakeDevice()
    backend = LinkClientBackend(link)
    backend.bind(device)
    del device
    gc.collect()
    assert backend.drain_rx() == 0
    backend.stop()


def test_link_backend_drain_limit() -> None:
    link = FakeLink()
    device = FakeDevice()
    backend = LinkClientBackend(link)
    backend.bind(device)
    link.incoming.put(b"one")
    link.incoming.put(b"two")
    assert _wait_until(lambda: backend.pending == 2)
    assert backend.drain_rx(1) == 1
    assert backend.pending == 1
    backend.stop()


def test_link_backend_direct_sink_bypasses_queue() -> None:
    """指定 direct_sink 时到达帧直接交给接收槽, 不再进入后端队列."""
    link = FakeLink()
    received: list[bytes] = []
    wakes: list[bool] = []

    def _sink(frame: bytes) -> bool:
        received.append(frame)
        return True

    backend = LinkClientBackend(
        link,
        wake=lambda: wakes.append(True),
        direct_sink=_sink,
    )
    try:
        link.incoming.put(b"frame")
        assert _wait_until(lambda: len(received) == 1)
        assert received == [b"frame"]
        assert backend.pending == 0
        assert wakes == [True]
    finally:
        backend.stop()


def test_socket_link_round_trip() -> None:
    left, right = socket.socketpair()
    sender = SocketNetLink(sock=left)
    receiver = SocketNetLink(sock=right)
    try:
        sender.send(b"frame")
        assert receiver.receive(1.0) == b"frame"
    finally:
        sender.close()
        receiver.close()


def test_socket_link_rejects_oversized_frame() -> None:
    left, right = socket.socketpair()
    link = SocketNetLink(sock=left)
    try:
        with pytest.raises(ValueError):
            link.send(b"x" * (MAX_LINK_FRAME + 1))
    finally:
        link.close()
        right.close()


def test_virtio_net_set_backend_and_drain() -> None:
    link = FakeLink()
    backend = LinkClientBackend(link)
    net = VirtIONet(
        mem_read=lambda addr, size: bytes(size),
        mem_write=lambda addr, data: None,
    )
    net.set_backend(backend)
    link.incoming.put(b"rx-frame")
    assert _wait_until(lambda: backend.pending == 1)
    assert net.drain_link_rx() == 1
    assert net.rx_pending == 1
    net.stop()


def test_device_set_reports_link_pollable_device() -> None:
    net = VirtIONet(
        mem_read=lambda addr, size: bytes(size),
        mem_write=lambda addr, data: None,
    )
    devices = DeviceSet({"net0": net})
    assert devices.pollable == (net,)


def test_platform_config_applies_net0_mac(emu_factory) -> None:
    mac = bytes.fromhex("020000000001")
    config = PlatformConfig.minimal()
    config.periph.configure_slot(
        "net0",
        base=0x1000_7000,
        options=(("mac", mac),),
    )
    emu = emu_factory(config)
    net = emu.peripherals.get("net0")
    assert net is not None
    assert net.mac == mac
