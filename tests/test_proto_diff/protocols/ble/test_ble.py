"""HCI/L2CAP 解析、归一化与比较的用例."""

from __future__ import annotations

from pathlib import Path

from pyremu.proto_diff.differential.compare import compare
from pyremu.proto_diff.differential.trace import normalize
from pyremu.proto_diff.event_log import EventLog, EventLogWriter, read_log
from pyremu.proto_diff.link import (
    FrameLink,
    FrameLinkConfig,
    FrameSchedule,
)
from pyremu.proto_diff.protocols import ble
from pyremu.proto_diff.protocols.ble.controller import (
    acl_packet,
    command,
    EVT_COMMAND_COMPLETE,
    EVT_COMMAND_STATUS,
    EVT_CONNECTION_COMPLETE,
    EVT_NUM_COMP_PKTS,
    EVT_REMOTE_FEATURES,
    MinimalController,
    OP_CREATE_CONNECTION,
    OP_READ_BD_ADDR,
    OP_READ_BUFFER_SIZE,
    OP_READ_REMOTE_FEATURES,
    OP_RESET,
)
from pyremu.proto_diff.protocols.ble.fragment import L2capReassembler
from pyremu.proto_diff.protocols.ble.semantics import (
    L2capSemanticModel,
)
from pyremu.proto_diff.semantics import FeedbackKind
from pyremu.proto_diff.types import (
    SemanticModel,
)

L2CAP_SIGNALING_CID = 0x0001
L2CAP_DATA_CID = 0x0040


def hci_acl(payload: bytes, *, handle: int = 0x40) -> bytes:
    handle_flags = (handle & 0x0FFF) | (0x2 << 12)
    return (
        b"\x02"
        + handle_flags.to_bytes(2, "little")
        + len(payload).to_bytes(2, "little")
        + payload
    )


def l2cap(cid: int, payload: bytes) -> bytes:
    return (
        len(payload).to_bytes(2, "little") + cid.to_bytes(2, "little") + payload
    )


def signaling(code: int, ident: int, parameters: bytes = b"") -> bytes:
    return (
        bytes([code, ident])
        + len(parameters).to_bytes(2, "little")
        + parameters
    )


def _make_ble_link(
    capture: str | None = None,
    semantic_model: SemanticModel | None = None,
) -> FrameLink:
    return FrameLink(
        FrameLinkConfig(
            schedule=FrameSchedule(events={}),
            frame_parser=ble.default_frame_parser(),
            capture=capture,
            semantic_model=semantic_model,
        )
    )


def test_ble_parser_extracts_hci_and_l2cap() -> None:
    frame = hci_acl(
        l2cap(
            L2CAP_SIGNALING_CID,
            signaling(2, 7, b"\x01\x02"),
        )
    )
    meta = ble.default_frame_parser().parse(frame)
    assert meta["status"] == "ok"
    assert meta["hci"]["handle"] == 0x40
    assert meta["hci"]["pb"] == 2
    assert meta["l2cap"]["cid"] == L2CAP_SIGNALING_CID
    assert meta["l2cap"]["signaling"]["code"] == 2
    assert meta["l2cap"]["signaling"]["ident"] == 7


def test_ble_parser_records_payload_offset() -> None:
    frame = hci_acl(l2cap(L2CAP_DATA_CID, b"abc"))
    meta = ble.default_frame_parser().parse(
        frame,
        is_include_payload=True,
    )
    info = meta["l2cap"]
    assert frame[info["payload_offset"] :][: info["payload_length"]] == b"abc"


def test_ble_normalizes_identifiers(tmp_path: Path) -> None:
    log = _write_variant(
        tmp_path / "ble.jsonl.gz",
        base_ident=5,
        data=b"abc",
    )
    trace = normalize(log, ble.default_normalizers())
    events = trace.directions["a->b"]
    signaling_events = [event for event in events if event.kind == "signaling"]
    assert [event.field("ident") for event in signaling_events] == [0, 1]
    data_events = [event for event in events if event.kind == "data"]
    assert [event.length for event in data_events] == [3]


def test_ble_semantic_matches_identifier_offset(tmp_path: Path) -> None:
    first = _write_variant(
        tmp_path / "first.jsonl.gz",
        base_ident=5,
        data=b"abc",
    )
    second = _write_variant(
        tmp_path / "second.jsonl.gz",
        base_ident=9,
        data=b"abc",
    )
    report = compare(
        normalize(first, ble.default_normalizers()),
        normalize(second, ble.default_normalizers()),
        ble.default_comparators(),
    )
    assert report.is_match


def test_ble_semantic_detects_data_length(tmp_path: Path) -> None:
    first = _write_variant(
        tmp_path / "first.jsonl.gz",
        base_ident=5,
        data=b"abc",
    )
    second = _write_variant(
        tmp_path / "second.jsonl.gz",
        base_ident=5,
        data=b"abcd",
    )
    report = compare(
        normalize(first, ble.default_normalizers()),
        normalize(second, ble.default_normalizers()),
        ble.default_comparators(),
    )
    assert not report.is_match
    assert "l2cap.data" in {item.rule for item in report.mismatches}


def test_ble_semantic_detects_data_payload(tmp_path: Path) -> None:
    first = _write_variant(
        tmp_path / "first.jsonl.gz",
        base_ident=5,
        data=b"abc",
        capture="full",
    )
    second = _write_variant(
        tmp_path / "second.jsonl.gz",
        base_ident=5,
        data=b"abd",
        capture="full",
    )
    report = compare(
        normalize(first, ble.default_normalizers()),
        normalize(second, ble.default_normalizers()),
        ble.default_comparators(),
    )
    assert not report.is_match
    assert "l2cap.data" in {item.rule for item in report.mismatches}


def _write_variant(
    path: Path,
    *,
    base_ident: int,
    data: bytes,
    capture: str = "meta",
) -> EventLog:
    link = _make_ble_link(capture)
    writer = EventLogWriter(
        path,
        run_id=path.stem,
        variant=path.stem,
        capture=capture,
    )
    frames = (
        hci_acl(
            l2cap(
                L2CAP_SIGNALING_CID,
                signaling(2, base_ident, b"\x01\x00"),
            )
        ),
        hci_acl(l2cap(L2CAP_DATA_CID, data)),
        hci_acl(
            l2cap(
                L2CAP_SIGNALING_CID,
                signaling(3, (base_ident + 1) & 0xFF, b"\x01\x00"),
            )
        ),
    )
    for now, frame in enumerate(frames):
        for record in link.receive("a", frame, now):
            writer.write(record)
    writer.close()
    return read_log(path)


def test_controller_answers_initialization_commands() -> None:
    controller = MinimalController(address=bytes.fromhex("010203040506"))
    controller.from_host(command(OP_RESET))
    controller.from_host(command(OP_READ_BUFFER_SIZE))
    controller.from_host(command(OP_READ_BD_ADDR))
    events = controller.poll_host()
    assert [event[1] for event in events] == [EVT_COMMAND_COMPLETE] * 3
    assert events[1][4:6] == OP_READ_BUFFER_SIZE.to_bytes(2, "little")
    assert events[2][7:13] == bytes.fromhex("010203040506")


def test_controller_creates_connection() -> None:
    peer = bytes.fromhex("0a0b0c0d0e0f")
    controller = MinimalController(
        address=bytes.fromhex("010203040506"),
        peer_address=peer,
    )
    parameters = peer + b"\x01\x00\x00\x00\x00\x00\x00"
    controller.from_host(command(OP_CREATE_CONNECTION, parameters))
    events = controller.poll_host()
    assert [event[1] for event in events] == [
        EVT_COMMAND_STATUS,
        EVT_CONNECTION_COMPLETE,
    ]
    assert events[1][6:12] == peer


def test_controller_drops_acl_with_mismatched_length() -> None:
    controller = MinimalController(
        address=bytes.fromhex("010203040506"),
    )
    corrupted = ble.acl_packet(0x0099, b"payload")
    corrupted = corrupted[:-1] + b"X" * 4
    controller.from_link(corrupted)
    assert controller.poll_host() == []


def test_controller_relays_acl_both_ways() -> None:
    controller = MinimalController(
        address=bytes.fromhex("010203040506"),
    )
    outgoing = ble.acl_packet(0x0040, b"payload")
    controller.from_host(outgoing)
    assert controller.poll_link() == [outgoing]

    incoming = ble.acl_packet(0x0099, b"payload")
    controller.from_link(incoming)
    relayed = controller.poll_host()
    acl = [item for item in relayed if item[:1] == b"\x02"]
    assert len(acl) == 1
    assert int.from_bytes(acl[0][1:3], "little") & 0x0FFF == 0x0040
    assert any(item[:2] == b"\x04\x13" for item in relayed)


def test_tunnel_parser_extracts_hci_and_l2cap() -> None:
    hci = hci_acl(
        l2cap(L2CAP_DATA_CID, b"abc"),
    )
    frame = ble.build_frame(
        hci,
        dst_mac=bytes.fromhex("020000000002"),
        src_mac=bytes.fromhex("020000000001"),
    )
    meta = ble.default_tunnel_parser().parse(frame)
    assert meta["status"] == "ok"
    assert meta["link"]["ethertype"] == ble.HCI_TUNNEL_ETHERTYPE
    assert meta["l2cap"]["cid"] == L2CAP_DATA_CID
    assert meta["l2cap"]["payload_length"] == 3


def test_l2cap_messages_are_reassembled_across_acl_fragments() -> None:
    pdu = l2cap(L2CAP_DATA_CID, b"abcdefgh")
    first = hci_acl(pdu[:5])
    second_flags = (0x40 & 0x0FFF) | (0x1 << 12)
    second = (
        b"\x02"
        + second_flags.to_bytes(2, "little")
        + (len(pdu) - 5).to_bytes(2, "little")
        + pdu[5:]
    )
    reassembler = L2capReassembler()
    assert reassembler.add_acl(first) is None
    message = reassembler.add_acl(second)
    assert message is not None
    assert message.handle == 0x40
    assert message.cid == L2CAP_DATA_CID
    assert message.payload == b"abcdefgh"


def test_l2cap_semantic_model_valid_request_and_reply() -> None:
    link = _make_ble_link(semantic_model=ble.default_semantic_model())
    link.receive(
        "a",
        hci_acl(
            l2cap(
                L2CAP_SIGNALING_CID,
                signaling(2, 7, b"\x01\x02"),
            )
        ),
        0,
    )
    link.receive(
        "b",
        hci_acl(
            l2cap(
                L2CAP_SIGNALING_CID,
                signaling(3, 7, b"\x00\x40\x00\x00"),
            )
        ),
        1,
    )

    feedback = link.feedback()
    assert len(feedback) == 1
    assert feedback[0].kind == FeedbackKind.VALID_RESPONSE
    assert feedback[0].rule == "l2cap.signaling"
    assert feedback[0].fields == (
        ("code", 3),
        ("expected_code", 3),
        ("ident", 7),
    )


def test_l2cap_semantic_model_reports_invalid_code() -> None:
    link = _make_ble_link(semantic_model=ble.default_semantic_model())
    link.receive(
        "a",
        hci_acl(l2cap(L2CAP_SIGNALING_CID, signaling(2, 7))),
        0,
    )
    link.receive(
        "b",
        hci_acl(l2cap(L2CAP_SIGNALING_CID, signaling(5, 7))),
        1,
    )

    feedback = link.feedback()
    assert len(feedback) == 1
    assert feedback[0].kind == FeedbackKind.INVALID_RESPONSE
    assert feedback[0].rule == "l2cap.signaling"
    assert feedback[0].fields == (
        ("actual_code", 5),
        ("expected_code", 3),
        ("ident", 7),
    )


def test_l2cap_semantic_model_accepts_command_reject() -> None:
    link = _make_ble_link(semantic_model=ble.default_semantic_model())
    link.receive(
        "a",
        hci_acl(l2cap(L2CAP_SIGNALING_CID, signaling(8, 9))),
        0,
    )
    link.receive(
        "b",
        hci_acl(l2cap(L2CAP_SIGNALING_CID, signaling(1, 9))),
        1,
    )

    feedback = link.feedback()
    assert len(feedback) == 1
    assert feedback[0].kind == FeedbackKind.VALID_RESPONSE
    assert feedback[0].fields == (
        ("code", 1),
        ("expected_code", 9),
        ("ident", 9),
    )


def test_l2cap_semantic_model_unsolicited_response_is_unexpected() -> None:
    link = _make_ble_link(semantic_model=ble.default_semantic_model())
    link.receive(
        "b",
        hci_acl(l2cap(L2CAP_SIGNALING_CID, signaling(3, 7))),
        0,
    )

    feedback = link.feedback()
    assert len(feedback) == 1
    assert feedback[0].kind == FeedbackKind.UNEXPECTED_RESPONSE
    assert feedback[0].rule == "l2cap.signaling"
    assert feedback[0].fields == (("code", 3), ("ident", 7))


def test_l2cap_semantic_model_reports_timeout() -> None:
    link = _make_ble_link(semantic_model=L2capSemanticModel(timeout_ms=50))
    link.receive(
        "a",
        hci_acl(l2cap(L2CAP_SIGNALING_CID, signaling(2, 7))),
        0,
    )
    link.advance(51)

    feedback = link.feedback()
    assert len(feedback) == 1
    assert feedback[0].kind == FeedbackKind.MISSING_RESPONSE
    assert feedback[0].rule == "l2cap.signaling"
    assert feedback[0].fields == (("code", 2), ("ident", 7))


def test_controller_defers_unconnected_acl_until_connection() -> None:
    controller = MinimalController(
        address=bytes.fromhex("010203040506"),
        defer_unconnected_acl=True,
    )
    peer = bytes.fromhex("0a0b0c0d0e0f")
    incoming = acl_packet(0x0099, b"payload")
    controller.from_link(incoming)
    deferred = controller.poll_host()
    assert len(deferred) == 1
    assert deferred[0][1] == 0x04

    controller.from_host(command(OP_CREATE_CONNECTION, peer))
    events = controller.poll_host()
    assert [event[1] for event in events[:2]] == [
        EVT_COMMAND_STATUS,
        EVT_CONNECTION_COMPLETE,
    ]
    assert events[2][:1] == b"\x02"


def test_controller_reports_acl_completed_packets() -> None:
    controller = MinimalController(address=bytes.fromhex("010203040506"))
    controller.from_host(acl_packet(0x0040, b"payload"))
    events = controller.poll_host()
    assert len(events) == 1
    assert events[0][1] == EVT_NUM_COMP_PKTS
    assert events[0][4:6] == (0x0040).to_bytes(2, "little")


def test_controller_remote_features_event_matches_handle() -> None:
    controller = MinimalController(address=bytes.fromhex("010203040506"))
    controller.from_host(
        command(OP_READ_REMOTE_FEATURES, (0x0040).to_bytes(2, "little"))
    )
    events = controller.poll_host()
    assert events[0][1] == EVT_COMMAND_STATUS
    assert events[1][1] == EVT_REMOTE_FEATURES
    assert events[1][4:6] == (0x0040).to_bytes(2, "little")


def test_controller_answers_kernel_init_commands() -> None:
    controller = MinimalController(address=bytes.fromhex("010203040506"))
    for opcode in (0x0C03, 0x1001, 0x1002, 0x1003, 0x1005, 0x1009, 0x0C14):
        controller.from_host(command(opcode))
    events = controller.poll_host()
    assert [event[1] for event in events] == [EVT_COMMAND_COMPLETE] * 7
    local_version = events[1]
    assert local_version[6] == 0
    local_commands = events[2]
    assert local_commands[6] == 0
    assert local_commands[7:] == bytes(64)


def test_controller_init_responses_have_matching_lengths() -> None:
    """初始化命令的完成事件参数长度与内核期望一致."""
    controller = MinimalController(address=bytes.fromhex("010203040506"))
    expected = {
        0x0C14: 249,
        0x0C23: 4,
        0x0C25: 3,
        0x0C38: 2,
        0x0C39: 2,
    }
    for opcode in expected:
        controller.from_host(command(opcode))
    events = controller.poll_host()
    assert len(events) == len(expected)
    for event, size in zip(events, expected.values()):
        assert event[1] == EVT_COMMAND_COMPLETE
        assert len(event[6:]) == size
