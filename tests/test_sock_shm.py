# SPDX-LICENSE-IDENTIFIER: MIT
"""共享内存帧链路、Broker 与端点的进程间转发."""

from __future__ import annotations

import multiprocessing
import threading

from pyremu.proto_diff.broker import BrokerConfig, BrokerServer
from pyremu.proto_diff.endpoint import EndpointConfig, MinimalEndpoint
from pyremu.proto_diff.protocols import eth
from pyremu.proto_diff.shm_link import SharedFrameHub


def _tx_worker(hub: SharedFrameHub, result) -> None:
    link = hub.endpoint_link("tx")
    try:
        link.send(b"hello")
        result.put(("tx", link.receive(2.0)))
    finally:
        link.close()


def _rx_worker(hub: SharedFrameHub, result) -> None:
    link = hub.endpoint_link("rx")
    try:
        frame = link.receive(2.0)
        link.send(b"world")
        result.put(("rx", frame))
    finally:
        link.close()


def _shared_broker(hub: SharedFrameHub) -> BrokerServer:
    broker = BrokerServer(
        BrokerConfig(
            socket_path=None,
            frame_parser=eth.default_frame_parser(),
        ),
        links=hub.broker_links(),
    )
    broker.start()
    assert broker.wait_connected(("tx", "rx"), 1.0)
    return broker


def test_shared_broker_relays_frames_across_processes() -> None:
    hub = SharedFrameHub.create(1 << 16)
    ctx = multiprocessing.get_context("spawn")
    result = ctx.Queue()
    tx = ctx.Process(target=_tx_worker, args=(hub, result))
    rx = ctx.Process(target=_rx_worker, args=(hub, result))
    tx.start()
    rx.start()
    broker = _shared_broker(hub)
    try:
        received = dict(result.get(timeout=2.0) for _ in range(2))
    finally:
        tx.join(2.0)
        rx.join(2.0)
        broker.stop()
        hub.close()
        hub.unlink()

    assert received == {"tx": b"world", "rx": b"hello"}


def test_shared_endpoints_exchange_frames() -> None:
    hub = SharedFrameHub.create(1 << 16)
    broker = _shared_broker(hub)
    received: dict[str, list[bytes]] = {}
    stop = threading.Event()
    sender = MinimalEndpoint(
        EndpointConfig(
            send_frames=(b"a1", b"a2"),
            expect=2,
            timeout_s=2.0,
        )
    )
    echo = MinimalEndpoint(EndpointConfig(echo=True, timeout_s=2.0))
    tx = threading.Thread(
        target=lambda: received.setdefault(
            "tx",
            sender.run(hub.endpoint_link("tx")),
        )
    )
    rx = threading.Thread(
        target=lambda: echo.run(hub.endpoint_link("rx"), stop)
    )
    try:
        tx.start()
        rx.start()
        tx.join(3.0)
        assert not tx.is_alive()
        assert received["tx"] == [b"a1", b"a2"]
    finally:
        stop.set()
        rx.join(2.0)
        broker.stop()
        hub.close()
        hub.unlink()
