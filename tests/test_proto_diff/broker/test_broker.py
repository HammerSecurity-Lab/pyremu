"""A <--> Broker <--> B 的转发与端点用例."""

from __future__ import annotations

from pathlib import Path
import threading

from pyremu.proto_diff.broker import BrokerConfig, BrokerServer
from pyremu.proto_diff.broker.metrics import (
    BrokerMetrics,
    CORRUPT_POSITION_LIMIT,
)
from pyremu.proto_diff.endpoint import EndpointConfig, MinimalEndpoint
from pyremu.proto_diff.event_log import FrameRecord, read_log
from pyremu.proto_diff.link import Action, FrameEvent, FrameSchedule
from pyremu.proto_diff.ops import (
    Patch,
)
from pyremu.proto_diff.protocols import ble, eth
from pyremu.proto_diff.protocols.ble.endpoint import (
    TunnelEndpoint,
    TunnelEndpointConfig,
)
from pyremu.sock.net_link import SocketNetLink


def _wait_path(path: Path, timeout: float = 2.0) -> None:
    del timeout
    if not path.exists():
        raise AssertionError(f"socket not created: {path}")


def _wait_connected(
    server: BrokerServer,
    name: str,
    timeout: float = 2.0,
) -> None:
    if not server.wait_connected((name,), timeout):
        raise AssertionError(f"endpoint {name} not connected")


def _start_broker(
    tmp_path: Path,
    *,
    frame_parser=None,
    schedule: FrameSchedule | None = None,
    log_path: Path | None = None,
) -> tuple[BrokerServer, Path]:
    path = tmp_path / "broker.sock"
    server = BrokerServer(
        BrokerConfig(
            socket_path=path,
            frame_parser=frame_parser or eth.default_frame_parser(),
            schedule=schedule or FrameSchedule(events={}),
            log_path=log_path,
        )
    )
    server.start()
    _wait_path(path)
    return server, path


def test_broker_relays_frames(tmp_path: Path) -> None:
    server, path = _start_broker(tmp_path)
    first = SocketNetLink(path=path)
    second = SocketNetLink(path=path)
    try:
        first.send(b"one")
        assert second.receive(1.0) == b"one"
        second.send(b"two")
        assert first.receive(1.0) == b"two"
    finally:
        first.close()
        second.close()
        server.stop()


def test_broker_records_metrics(tmp_path: Path) -> None:
    """Broker 统计帧数、字节数、动作分布与经验延迟分位数."""
    server, path = _start_broker(tmp_path)
    first = SocketNetLink(path=path)
    second = SocketNetLink(path=path)
    try:
        first.send(b"one")
        assert second.receive(1.0) == b"one"
        second.send(b"two")
        assert first.receive(1.0) == b"two"
    finally:
        first.close()
        second.close()
        server.stop()
    metrics = server.metrics()
    assert metrics["frames_in"] == 2
    assert metrics["bytes_in"] == 6
    assert metrics["frames_out"] == 2
    assert metrics["bytes_out"] == 6
    assert metrics["actions"]["pass"] == 2
    for action in (
        "pass",
        "drop",
        "corrupt",
        "delay",
        "replay",
        "duplicate",
    ):
        assert action in metrics["actions"]
    assert metrics["delivered"] == 2
    assert metrics["latency"]["count"] >= 2
    assert "p95_ms" in metrics["latency"]
    assert metrics["actions"]["corrupt"] == {}
    assert "corrupt" not in metrics


def test_broker_pending_state_tracks_delayed_frame(tmp_path: Path) -> None:
    schedule = FrameSchedule(
        events={
            ("a->b", 1): FrameEvent("a->b", 1, Action.DELAY, delay_ms=200),
        }
    )
    server, path = _start_broker(tmp_path, schedule=schedule)
    first = SocketNetLink(path=path)
    second = SocketNetLink(path=path)
    try:
        first.send(b"late")
        assert server.wait_for_in_flight(1.0)
        state = server.pending_state()
        assert state["in_flight"] == 1
        assert not state["is_drained"]
        assert state["next_wake_ms"] is not None
        assert second.receive(1.0) == b"late"
        assert server.wait_for_drained(1.0)
    finally:
        first.close()
        second.close()
        server.stop()


def test_broker_wait_returns_after_stop(tmp_path: Path) -> None:
    server, _path = _start_broker(tmp_path)
    timer = threading.Timer(0.1, server.stop)
    timer.start()
    try:
        server.wait(2.0)
    finally:
        timer.cancel()


def test_broker_wait_connected_blocks_until_links_arrive(
    tmp_path: Path,
) -> None:
    server, path = _start_broker(tmp_path)
    first = SocketNetLink(path=path)
    try:
        assert server.wait_connected(("a",), 1.0)
        assert not server.wait_connected(("a", "b"), 0.05)
        second = SocketNetLink(path=path)
        try:
            assert server.wait_connected(("a", "b"), 1.0)
        finally:
            second.close()
    finally:
        first.close()
        server.stop()


def test_broker_drops_frame_and_writes_log(tmp_path: Path) -> None:
    log_path = tmp_path / "events.jsonl.gz"
    schedule = FrameSchedule(
        events={
            ("a->b", 1): FrameEvent("a->b", 1, Action.DROP),
        }
    )
    server, path = _start_broker(
        tmp_path,
        schedule=schedule,
        log_path=log_path,
    )
    first = SocketNetLink(path=path)
    second = SocketNetLink(path=path)
    try:
        first.send(b"lost")
        assert second.receive(0.3) is None
    finally:
        first.close()
        second.close()
        server.stop()
    log = read_log(log_path)
    assert [record.action for record in log.frames] == ["drop"]


def test_endpoints_exchange_through_broker(tmp_path: Path) -> None:
    server, path = _start_broker(tmp_path)
    result: dict[str, list[bytes]] = {}
    sender = MinimalEndpoint(
        EndpointConfig(
            send_frames=(b"a1", b"a2"),
            expect=2,
            timeout_s=2.0,
        )
    )
    sender_thread = threading.Thread(
        target=lambda: result.setdefault(
            "frames",
            sender.run(SocketNetLink(path=path)),
        )
    )
    sender_thread.start()
    _wait_connected(server, "a")
    stop = threading.Event()
    echo = MinimalEndpoint(
        EndpointConfig(
            echo=True,
            timeout_s=2.0,
        )
    )
    echo_thread = threading.Thread(
        target=lambda: echo.run(SocketNetLink(path=path), stop)
    )
    echo_thread.start()
    try:
        _wait_connected(server, "b")
        sender_thread.join(3.0)
        assert not sender_thread.is_alive()
        assert result["frames"] == [b"a1", b"a2"]
    finally:
        stop.set()
        echo_thread.join(2.0)
        server.stop()


def test_broker_logs_ble_metadata(tmp_path: Path) -> None:
    log_path = tmp_path / "ble.jsonl.gz"
    server, path = _start_broker(
        tmp_path,
        frame_parser=ble.default_frame_parser(),
        log_path=log_path,
    )
    first = SocketNetLink(path=path)
    second = SocketNetLink(path=path)
    l2cap = (3).to_bytes(2, "little") + (0x40).to_bytes(2, "little") + b"abc"
    frame = (
        b"\x02"
        + (0x40 | 0x2000).to_bytes(2, "little")
        + len(l2cap).to_bytes(2, "little")
        + l2cap
    )
    try:
        first.send(frame)
        assert second.receive(1.0) == frame
    finally:
        first.close()
        second.close()
        server.stop()
    log = read_log(log_path)
    assert log.frames[0].output["l2cap"]["cid"] == 0x40


def test_tunnel_endpoints_exchange_hci(tmp_path: Path) -> None:
    log_path = tmp_path / "tunnel.jsonl.gz"
    server, path = _start_broker(
        tmp_path,
        frame_parser=ble.default_tunnel_parser(),
        log_path=log_path,
    )
    l2cap = (3).to_bytes(2, "little") + (0x40).to_bytes(2, "little") + b"abc"
    hci = (
        b"\x02"
        + (0x40 | 0x2000).to_bytes(2, "little")
        + len(l2cap).to_bytes(2, "little")
        + l2cap
    )
    first_mac = bytes.fromhex("020000000001")
    second_mac = bytes.fromhex("020000000002")
    result: dict[str, list[bytes]] = {}
    sender = TunnelEndpoint(
        TunnelEndpointConfig(
            src_mac=first_mac,
            dst_mac=second_mac,
            send_packets=(hci,),
            expect=1,
            timeout_s=2.0,
        )
    )
    sender_thread = threading.Thread(
        target=lambda: result.setdefault(
            "frames",
            sender.run(SocketNetLink(path=path)),
        )
    )
    sender_thread.start()
    _wait_connected(server, "a")
    stop = threading.Event()
    echo = TunnelEndpoint(
        TunnelEndpointConfig(
            src_mac=second_mac,
            dst_mac=first_mac,
            timeout_s=2.0,
            echo_acl=True,
        )
    )
    echo_thread = threading.Thread(
        target=lambda: echo.run(SocketNetLink(path=path), stop)
    )
    echo_thread.start()
    try:
        _wait_connected(server, "b")
        sender_thread.join(3.0)
        assert not sender_thread.is_alive()
        assert result["frames"] == [hci]
    finally:
        stop.set()
        echo_thread.join(2.0)
        server.stop()
    log = read_log(log_path)
    assert any(
        record.output is not None and "l2cap" in record.output
        for record in log.frames
    )


def test_broker_corrupt_metrics_track_operation_and_positions() -> None:
    """corrupt 统计记录操作次数、子操作与位置."""
    metrics = BrokerMetrics()
    metrics.add_record(
        FrameRecord(
            direction="a->b",
            frame=1,
            action="corrupt",
            patches=(Patch(22, 1, b"x", operation="flip_bit"),),
            received_ms=0,
            released_ms=1,
        )
    )
    metrics.add_record(
        FrameRecord(
            direction="a->b",
            frame=2,
            action="corrupt",
            patches=(
                Patch(22, 1, b"y", operation="flip_bit"),
                Patch(47, 1, b"z", operation="invert"),
            ),
            received_ms=0,
            released_ms=1,
        )
    )
    data = metrics.to_json()
    assert data["actions"]["corrupt"] == {"flip_bit": 2, "invert": 1}
    assert data["actions"]["corrupt"] != 2
    assert data["corrupt_positions"] == {
        "offset=22,delete=1": 2,
        "offset=47,delete=1": 1,
    }


def test_broker_metrics_track_parse_status_by_action() -> None:
    metrics = BrokerMetrics()
    metrics.add_record(
        FrameRecord(
            direction="a->b",
            frame=1,
            action="pass",
            output={"status": "ok", "link": {"ethertype": 0x0800}},
        )
    )
    metrics.add_record(
        FrameRecord(
            direction="a->b",
            frame=2,
            action="corrupt",
            patches=(Patch(22, 1, b"x", operation="invert"),),
            output={"status": "truncated"},
        )
    )
    data = metrics.to_json()
    assert data["parse_status"] == {"ok": 1, "truncated": 1}
    assert data["corrupt_parse_status"] == {"truncated": 1}


def test_broker_corrupt_metrics_omit_large_positions() -> None:
    """位置种类超过上限时只输出子操作计数."""
    metrics = BrokerMetrics()
    for index in range(CORRUPT_POSITION_LIMIT + 1):
        metrics.add_record(
            FrameRecord(
                direction="a->b",
                frame=1,
                action="corrupt",
                patches=(Patch(index, 1, b"x", operation="random"),),
                received_ms=0,
                released_ms=1,
            )
        )
    data = metrics.to_json()
    assert data["actions"]["corrupt"] == {"random": CORRUPT_POSITION_LIMIT + 1}
    assert "corrupt_positions" not in data


def test_broker_captures_protocol_flow_sequence(tmp_path: Path) -> None:
    server, path = _start_broker(tmp_path)
    first = SocketNetLink(path=path)
    second = SocketNetLink(path=path)
    try:
        first.send(b"one")
        assert second.receive(1.0) == b"one"
        second.send(b"two")
        assert first.receive(1.0) == b"two"
        assert server.wait_for_captured_count(2, 2.0)
    finally:
        first.close()
        second.close()
        server.stop()
    sequence = server.captured_sequence()
    assert [(item.direction, item.frame) for item in sequence] == [
        ("a", b"one"),
        ("b", b"two"),
    ]
