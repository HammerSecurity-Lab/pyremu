# SPDX-LICENSE-IDENTIFIER: MIT
"""协议语义反馈与语义轨迹差分用例."""

from __future__ import annotations

from pathlib import Path

from pyremu.proto_diff.broker import BrokerConfig, BrokerServer
from pyremu.proto_diff.differential.compare import compare
from pyremu.proto_diff.differential.trace import normalize
from pyremu.proto_diff.event_log import EventLog, FrameRecord, read_log
from pyremu.proto_diff.link import (
    FrameLink,
    FrameLinkConfig,
    FrameSchedule,
)
from pyremu.proto_diff.protocols import eth
from pyremu.proto_diff.protocols.arp import ArpSemanticModel
from pyremu.proto_diff.protocols.arp.frames import arp_frame
from pyremu.proto_diff.protocols.icmp import (
    IcmpSemanticModel,
    Icmpv6SemanticModel,
)
from pyremu.proto_diff.protocols.icmp.frames import (
    icmp_frame,
    icmpv6_echo_frame,
    icmpv6_neighbor_frame,
)
from pyremu.proto_diff.protocols.tcp import TcpSemanticModel
from pyremu.proto_diff.protocols.tcp.frames import tcp_frame
from pyremu.proto_diff.semantics import FeedbackKind, SemanticTraceNormalizer
from pyremu.proto_diff.types import SemanticModel
from pyremu.sock.net_link import SocketNetLink
from tests.test_proto_diff.helpers import (
    TCP_ACK,
    TCP_PSH_ACK,
    TCP_SYN,
)

SYN_ACK = TCP_SYN | TCP_ACK


def _link(model: SemanticModel) -> FrameLink:
    return FrameLink(
        FrameLinkConfig(
            schedule=FrameSchedule(events={}),
            frame_parser=eth.default_frame_parser(),
            names=("a", "b"),
            base_latency_ms=0,
            semantic_model=model,
        )
    )


def _record(
    direction: str,
    frame: int,
    data: bytes,
    seq: int,
) -> FrameRecord:
    meta = eth.default_frame_parser().parse(data)
    return FrameRecord(
        direction=direction,
        frame=frame,
        action="pass",
        input=meta,
        output=meta,
        received_ms=seq,
        released_ms=seq,
        seq=seq,
    )


def test_packet_integrity_model_reports_bad_checksum() -> None:
    bad = bytearray(tcp_frame(100, 0, TCP_SYN))
    bad[50] ^= 0xFF
    link = _link(eth.default_semantic_model())
    link.receive("a", bytes(bad), now_ms=0)
    feedback = [
        item for item in link.feedback() if item.rule == "packet.integrity"
    ]
    assert len(feedback) == 1
    assert feedback[0].kind == FeedbackKind.INVALID_RESPONSE
    assert feedback[0].fields == (("errors", "tcp.checksum"),)


def test_tcp_semantic_model_valid_handshake_and_data() -> None:
    model = TcpSemanticModel()
    link = _link(model)
    link.receive("a", tcp_frame(100, 0, TCP_SYN), now_ms=0)
    link.receive("b", tcp_frame(200, 101, SYN_ACK), now_ms=1)
    link.receive("a", tcp_frame(101, 201, TCP_ACK), now_ms=2)
    link.receive("a", tcp_frame(101, 201, TCP_PSH_ACK, b"hello"), now_ms=3)
    link.receive("b", tcp_frame(201, 106, TCP_ACK), now_ms=4)

    feedback = link.feedback()
    assert [item.kind for item in feedback] == [
        FeedbackKind.VALID_RESPONSE,
        FeedbackKind.VALID_RESPONSE,
        FeedbackKind.VALID_RESPONSE,
    ]
    assert [item.rule for item in feedback] == [
        "tcp.syn",
        "tcp.syn-ack",
        "tcp.data",
    ]


def test_tcp_semantic_model_reports_invalid_ack() -> None:
    model = TcpSemanticModel()
    link = _link(model)
    link.receive("a", tcp_frame(100, 0, TCP_SYN), now_ms=0)
    link.receive("b", tcp_frame(200, 101, SYN_ACK), now_ms=1)
    link.receive("a", tcp_frame(101, 202, TCP_ACK), now_ms=2)

    feedback = link.feedback()
    assert feedback[-1].kind == FeedbackKind.INVALID_RESPONSE
    assert feedback[-1].rule == "tcp.syn-ack"
    assert feedback[-1].fields == (("ack_delta", 1),)


def test_tcp_semantic_model_reports_missing_response_on_timeout() -> None:
    link = _link(TcpSemanticModel(timeout_ms=100))
    link.receive("a", tcp_frame(100, 0, TCP_SYN), now_ms=0)
    link.advance(100)

    feedback = link.feedback()
    assert len(feedback) == 1
    assert feedback[0].kind == FeedbackKind.MISSING_RESPONSE
    assert feedback[0].rule == "tcp.syn"


def _trace(records: tuple[FrameRecord, ...]):
    log = EventLog(header={"variant": "v"}, frames=records, footer={})
    return normalize(log, (SemanticTraceNormalizer(TcpSemanticModel),))


def test_semantic_trace_normalizer_propagates_timeout() -> None:
    log = EventLog(
        header={"variant": "v"},
        frames=(_record("a->b", 1, tcp_frame(100, 0, TCP_SYN), 0),),
        footer={},
    )
    normalizer = SemanticTraceNormalizer(TcpSemanticModel, timeout_ms=50)
    trace = normalize(log, (normalizer,))

    events = trace.directions["a->b"]
    assert len(events) == 1
    assert events[0].kind == FeedbackKind.MISSING_RESPONSE.value
    assert events[0].field("rule") == "tcp.syn"


def test_eth_semantic_normalizers_accept_timeout() -> None:
    log = EventLog(
        header={"variant": "v"},
        frames=(_record("a->b", 1, tcp_frame(100, 0, TCP_SYN), 0),),
        footer={},
    )
    trace = normalize(log, eth.default_semantic_normalizers(50))

    events = trace.directions["a->b"]
    assert len(events) == 1
    assert events[0].kind == FeedbackKind.MISSING_RESPONSE.value
    assert events[0].field("rule") == "tcp.syn"


def test_semantic_trace_diff_detects_ack_mismatch() -> None:
    valid = (
        _record("a->b", 1, tcp_frame(100, 0, TCP_SYN), 0),
        _record("b->a", 1, tcp_frame(200, 101, SYN_ACK), 1),
        _record("a->b", 2, tcp_frame(101, 201, TCP_ACK), 2),
    )
    invalid = (
        valid[0],
        valid[1],
        _record("a->b", 2, tcp_frame(101, 202, TCP_ACK), 2),
    )

    report = compare(_trace(valid), _trace(invalid), {})

    assert not report.is_match
    assert any(
        item.rule == "event.value" and "ack_delta" in str(item.actual)
        for item in report.mismatches
    )


def test_broker_collects_tcp_semantic_feedback(tmp_path: Path) -> None:
    path = tmp_path / "broker.sock"
    log_path = tmp_path / "broker.jsonl.gz"
    server = BrokerServer(
        BrokerConfig(
            socket_path=path,
            frame_parser=eth.default_frame_parser(),
            semantic_model=TcpSemanticModel(),
            log_path=log_path,
        )
    )
    server.start()
    assert path.exists()
    first = SocketNetLink(path=path)
    second = SocketNetLink(path=path)
    try:
        syn = tcp_frame(100, 0, TCP_SYN)
        syn_ack = tcp_frame(200, 101, SYN_ACK)
        ack = tcp_frame(101, 201, TCP_ACK)
        first.send(syn)
        assert second.receive(1.0) == syn
        second.send(syn_ack)
        assert first.receive(1.0) == syn_ack
        first.send(ack)
        assert second.receive(1.0) == ack
        assert server.wait_for_feedback_count(2, 2.0)
    finally:
        first.close()
        second.close()
        server.stop()
    feedback = server.semantic_feedback()
    assert [item.rule for item in feedback] == ["tcp.syn", "tcp.syn-ack"]
    assert server.metrics()["feedback"]["ok_resp"] == 2
    log = read_log(log_path)
    assert [item.rule for item in log.feedback] == ["tcp.syn", "tcp.syn-ack"]
    assert log.footer["feedback"] == 2
    coverage = server.coverage_set()
    assert coverage.transitions
    assert coverage.states


def test_tcp_semantic_model_treats_retransmission_as_same_request() -> None:
    link = _link(TcpSemanticModel())
    data = tcp_frame(101, 201, TCP_PSH_ACK, b"hello")
    link.receive("a", tcp_frame(100, 0, TCP_SYN), now_ms=0)
    link.receive("b", tcp_frame(200, 101, SYN_ACK), now_ms=1)
    link.receive("a", tcp_frame(101, 201, TCP_ACK), now_ms=2)
    link.receive("a", data, now_ms=3)
    link.receive("a", data, now_ms=4)
    link.receive("b", tcp_frame(201, 106, TCP_ACK), now_ms=5)

    data_feedback = [
        item for item in link.feedback() if item.rule == "tcp.data"
    ]
    assert len(data_feedback) == 1
    assert data_feedback[0].kind == FeedbackKind.VALID_RESPONSE


def test_tcp_semantic_model_marks_duplicate_ack() -> None:
    link = _link(TcpSemanticModel())
    link.receive("a", tcp_frame(100, 0, TCP_SYN), now_ms=0)
    link.receive("b", tcp_frame(200, 101, SYN_ACK), now_ms=1)
    link.receive("a", tcp_frame(101, 201, TCP_ACK), now_ms=2)
    link.receive("a", tcp_frame(101, 201, TCP_PSH_ACK, b"hello"), now_ms=3)
    link.receive("b", tcp_frame(201, 106, TCP_ACK), now_ms=4)
    link.receive("b", tcp_frame(201, 106, TCP_ACK), now_ms=5)

    assert link.feedback()[-1].kind == FeedbackKind.UNEXPECTED_RESPONSE
    assert link.feedback()[-1].rule == "tcp.duplicate-ack"


def test_tcp_semantic_model_fin_teardown() -> None:
    link = _link(TcpSemanticModel())
    link.receive("a", tcp_frame(100, 0, TCP_SYN), now_ms=0)
    link.receive("b", tcp_frame(200, 101, SYN_ACK), now_ms=1)
    link.receive("a", tcp_frame(101, 201, TCP_ACK), now_ms=2)
    link.receive(
        "a",
        tcp_frame(101, 201, TCP_ACK | 0x01),
        now_ms=3,
    )
    link.receive(
        "b",
        tcp_frame(201, 102, TCP_ACK | 0x01),
        now_ms=4,
    )
    link.receive("a", tcp_frame(102, 202, TCP_ACK), now_ms=5)

    fin_feedback = [item for item in link.feedback() if item.rule == "tcp.fin"]
    assert [item.kind for item in fin_feedback] == [
        FeedbackKind.VALID_RESPONSE,
        FeedbackKind.VALID_RESPONSE,
    ]


def test_tcp_semantic_model_rst_invalidates_pending() -> None:
    link = _link(TcpSemanticModel())
    link.receive("a", tcp_frame(100, 0, TCP_SYN), now_ms=0)
    link.receive("b", tcp_frame(200, 0, 0x04), now_ms=1)

    feedback = link.feedback()
    assert len(feedback) == 1
    assert feedback[0].kind == FeedbackKind.INVALID_RESPONSE
    assert feedback[0].rule == "tcp.rst"


def test_tcp_semantic_model_unsolicited_rst_is_unexpected() -> None:
    link = _link(TcpSemanticModel())
    link.receive("b", tcp_frame(200, 0, 0x04), now_ms=0)

    feedback = link.feedback()
    assert len(feedback) == 1
    assert feedback[0].kind == FeedbackKind.UNEXPECTED_RESPONSE
    assert feedback[0].rule == "tcp.rst"


def test_tcp_semantic_model_unsolicited_syn_ack_is_unexpected() -> None:
    link = _link(TcpSemanticModel())
    link.receive("b", tcp_frame(200, 0, SYN_ACK), now_ms=0)

    feedback = link.feedback()
    assert len(feedback) == 1
    assert feedback[0].kind == FeedbackKind.UNEXPECTED_RESPONSE
    assert feedback[0].rule == "tcp.syn-ack"
    assert feedback[0].fields == (("ack", 0), ("seq", 200))


def test_icmp_semantic_model_valid_and_invalid_reply() -> None:
    link = FrameLink(
        FrameLinkConfig(
            schedule=FrameSchedule(events={}),
            frame_parser=eth.default_frame_parser(),
            names=("a", "b"),
            base_latency_ms=0,
            semantic_model=IcmpSemanticModel(),
        )
    )
    link.receive(
        "a",
        icmp_frame(8, 0, 0x1234, 7, b"abc"),
        now_ms=0,
    )
    link.receive(
        "b",
        icmp_frame(0, 0, 0x1234, 7, b"abc"),
        now_ms=1,
    )
    link.receive(
        "a",
        icmp_frame(8, 0, 0x1234, 8, b"abc"),
        now_ms=2,
    )
    link.receive(
        "b",
        icmp_frame(0, 0, 0x1234, 9, b"abc"),
        now_ms=3,
    )

    feedback = link.feedback()
    assert [item.kind for item in feedback] == [
        FeedbackKind.VALID_RESPONSE,
        FeedbackKind.INVALID_RESPONSE,
    ]
    assert all(item.rule == "icmp.echo" for item in feedback)


def test_icmp_semantic_model_reports_timeout() -> None:
    link = FrameLink(
        FrameLinkConfig(
            schedule=FrameSchedule(events={}),
            frame_parser=eth.default_frame_parser(),
            names=("a", "b"),
            base_latency_ms=0,
            semantic_model=IcmpSemanticModel(timeout_ms=50),
        )
    )
    link.receive("a", icmp_frame(8, 0, 1, 1), now_ms=0)
    link.advance(50)

    feedback = link.feedback()
    assert len(feedback) == 1
    assert feedback[0].kind == FeedbackKind.MISSING_RESPONSE
    assert feedback[0].rule == "icmp.echo"


def test_icmp_semantic_model_unsolicited_reply_is_unexpected() -> None:
    link = FrameLink(
        FrameLinkConfig(
            schedule=FrameSchedule(events={}),
            frame_parser=eth.default_frame_parser(),
            names=("a", "b"),
            base_latency_ms=0,
            semantic_model=IcmpSemanticModel(),
        )
    )
    link.receive("b", icmp_frame(0, 0, 0x1234, 7, b"abc"), now_ms=0)

    feedback = link.feedback()
    assert len(feedback) == 1
    assert feedback[0].kind == FeedbackKind.UNEXPECTED_RESPONSE
    assert feedback[0].rule == "icmp.echo"
    assert feedback[0].fields == (
        ("code", 0),
        ("ident", 0x1234),
        ("payload_length", 3),
        ("seq", 7),
    )


def test_arp_semantic_model_valid_and_invalid_reply() -> None:
    requester_mac = bytes.fromhex("020000000001")
    responder_mac = bytes.fromhex("020000000002")
    link = _link(eth.default_semantic_model())
    link.receive(
        "a",
        arp_frame(1, requester_mac, "10.0.0.1", bytes(6), "10.0.0.2"),
        now_ms=0,
    )
    link.receive(
        "b",
        arp_frame(2, responder_mac, "10.0.0.2", requester_mac, "10.0.0.1"),
        now_ms=1,
    )
    link.receive(
        "a",
        arp_frame(1, requester_mac, "10.0.0.1", bytes(6), "10.0.0.3"),
        now_ms=2,
    )
    link.receive(
        "b",
        arp_frame(2, responder_mac, "10.0.0.3", bytes(6), "10.0.0.1"),
        now_ms=3,
    )

    feedback = link.feedback()
    assert [item.kind for item in feedback] == [
        FeedbackKind.VALID_RESPONSE,
        FeedbackKind.INVALID_RESPONSE,
    ]
    assert all(item.rule == "arp.resolve" for item in feedback)
    assert (
        "actual_target_mac",
        "00:00:00:00:00:00",
    ) in feedback[1].fields
    assert (
        "expected_sender_mac",
        "02:00:00:00:00:01",
    ) in feedback[1].fields


def test_arp_semantic_model_unsolicited_reply_is_unexpected() -> None:
    link = _link(eth.default_semantic_model())
    link.receive(
        "b",
        arp_frame(
            2,
            bytes.fromhex("020000000002"),
            "10.0.0.2",
            bytes.fromhex("020000000001"),
            "10.0.0.1",
        ),
        now_ms=0,
    )

    feedback = link.feedback()
    assert len(feedback) == 1
    assert feedback[0].kind == FeedbackKind.UNEXPECTED_RESPONSE
    assert feedback[0].rule == "arp.resolve"


def test_arp_semantic_model_reports_timeout() -> None:
    link = _link(ArpSemanticModel(timeout_ms=50))
    link.receive(
        "a",
        arp_frame(
            1,
            bytes.fromhex("020000000001"),
            "10.0.0.1",
            bytes(6),
            "10.0.0.2",
        ),
        now_ms=0,
    )
    link.advance(50)

    feedback = link.feedback()
    assert len(feedback) == 1
    assert feedback[0].kind == FeedbackKind.MISSING_RESPONSE
    assert feedback[0].rule == "arp.resolve"
    assert feedback[0].fields == (
        ("sender_ip", "10.0.0.1"),
        ("target_ip", "10.0.0.2"),
    )


def test_broker_semantic_coverage_ignores_transient_state_ids(
    tmp_path: Path,
) -> None:
    path = tmp_path / "broker.sock"
    server = BrokerServer(
        BrokerConfig(
            socket_path=path,
            frame_parser=eth.default_frame_parser(),
            semantic_model=TcpSemanticModel(),
        )
    )
    server.start()
    assert path.exists()
    first = SocketNetLink(path=path)
    second = SocketNetLink(path=path)
    try:
        exchanges = (
            (first, second, tcp_frame(100, 0, TCP_SYN)),
            (second, first, tcp_frame(200, 101, SYN_ACK)),
            (first, second, tcp_frame(101, 201, TCP_ACK)),
            (
                first,
                second,
                tcp_frame(101, 201, TCP_PSH_ACK, b"hello"),
            ),
            (second, first, tcp_frame(201, 106, TCP_ACK)),
            (
                first,
                second,
                tcp_frame(106, 201, TCP_PSH_ACK, b"world"),
            ),
            (second, first, tcp_frame(201, 111, TCP_ACK)),
        )
        for sender, receiver, frame in exchanges:
            sender.send(frame)
            assert receiver.receive(1.0) == frame
        assert server.wait_for_feedback_count(4, 2.0)
    finally:
        first.close()
        second.close()
        server.stop()
    coverage = server.coverage_set()
    assert coverage.transitions == {
        "tcp:ok_resp:tcp.syn",
        "tcp:ok_resp:tcp.syn-ack",
        "tcp:ok_resp:tcp.data",
    }
    assert not any("state-" in state for state in coverage.states)


def test_broker_expires_semantic_feedback_without_new_frames(
    tmp_path: Path,
) -> None:
    path = tmp_path / "broker.sock"
    server = BrokerServer(
        BrokerConfig(
            socket_path=path,
            frame_parser=eth.default_frame_parser(),
            semantic_model=TcpSemanticModel(timeout_ms=50),
        )
    )
    server.start()
    assert path.exists()
    first = SocketNetLink(path=path)
    second = SocketNetLink(path=path)
    try:
        syn = tcp_frame(100, 0, TCP_SYN)
        first.send(syn)
        assert second.receive(1.0) == syn
        assert server.wait_for_feedback_count(1, 2.0)
    finally:
        first.close()
        second.close()
        server.stop()
    feedback = server.semantic_feedback()
    assert len(feedback) == 1
    assert feedback[0].kind == FeedbackKind.MISSING_RESPONSE
    assert feedback[0].rule == "tcp.syn"


def test_icmpv6_semantic_model_tracks_echo_and_neighbor() -> None:
    link = FrameLink(
        FrameLinkConfig(
            schedule=FrameSchedule(events={}),
            frame_parser=eth.default_frame_parser(),
            names=("a", "b"),
            base_latency_ms=0,
            semantic_model=Icmpv6SemanticModel(timeout_ms=50),
        )
    )
    target = bytes.fromhex("fe800000000000000000000000000002")
    link.receive("a", icmpv6_echo_frame(128, 0, 1, 7, b"abc"), 0)
    link.receive("b", icmpv6_echo_frame(129, 0, 1, 7, b"abc"), 1)
    link.receive("a", icmpv6_neighbor_frame(135, target), 2)
    link.receive("b", icmpv6_neighbor_frame(136, target), 3)
    link.receive("a", icmpv6_neighbor_frame(135, target), 4)
    link.receive("b", icmpv6_neighbor_frame(136, target), 5)
    link.receive("a", icmpv6_neighbor_frame(135, target), 6)
    link.advance(6 + 50)

    feedback = link.feedback()
    assert [item.kind for item in feedback] == [
        FeedbackKind.VALID_RESPONSE,
        FeedbackKind.VALID_RESPONSE,
        FeedbackKind.VALID_RESPONSE,
        FeedbackKind.MISSING_RESPONSE,
    ]
    assert [item.rule for item in feedback] == [
        "icmpv6.echo",
        "icmpv6.neighbor",
        "icmpv6.neighbor",
        "icmpv6.neighbor",
    ]


def test_icmpv6_semantic_model_unsolicited_echo_reply_is_unexpected() -> None:
    link = FrameLink(
        FrameLinkConfig(
            schedule=FrameSchedule(events={}),
            frame_parser=eth.default_frame_parser(),
            names=("a", "b"),
            base_latency_ms=0,
            semantic_model=Icmpv6SemanticModel(timeout_ms=50),
        )
    )
    link.receive("b", icmpv6_echo_frame(129, 0, 1, 7, b"abc"), 0)

    feedback = link.feedback()
    assert len(feedback) == 1
    assert feedback[0].kind == FeedbackKind.UNEXPECTED_RESPONSE
    assert feedback[0].rule == "icmpv6.echo"
    assert feedback[0].fields == (
        ("code", 0),
        ("ident", 1),
        ("payload_length", 3),
        ("seq", 7),
    )


def test_icmpv6_semantic_model_ignores_dad_and_rejects_wrong_target() -> None:
    link = FrameLink(
        FrameLinkConfig(
            schedule=FrameSchedule(events={}),
            frame_parser=eth.default_frame_parser(),
            names=("a", "b"),
            base_latency_ms=0,
            semantic_model=Icmpv6SemanticModel(timeout_ms=50),
        )
    )
    target = bytes.fromhex("fe800000000000000000000000000002")
    other = bytes.fromhex("fe800000000000000000000000000003")
    link.receive(
        "a",
        icmpv6_neighbor_frame(135, target, src=bytes(16)),
        0,
    )
    link.advance(100)
    assert link.feedback() == ()

    link.receive("a", icmpv6_neighbor_frame(135, target), 101)
    link.receive("b", icmpv6_neighbor_frame(136, other), 102)
    feedback = link.feedback()
    assert [item.kind for item in feedback] == [
        FeedbackKind.INVALID_RESPONSE,
    ]
    assert feedback[0].rule == "icmpv6.neighbor"
