"""报文头提取的用例."""

from __future__ import annotations

from pyremu.proto_diff.protocols.eth import default_frame_parser
from tests.test_proto_diff.helpers import (
    arp_frame,
    icmp_frame,
    tcp_frame,
    TCP_PSH_ACK,
    udp_frame,
)


def test_extract_tcp_header() -> None:
    meta = default_frame_parser().parse(
        tcp_frame(1000, 2000, TCP_PSH_ACK, b"hello")
    )
    assert meta["status"] == "ok"
    assert meta["link"]["ethertype"] == 0x0800
    tcp = meta["transport"]["tcp"]
    assert tcp["seq"] == 1000
    assert tcp["ack"] == 2000
    assert tcp["payload_length"] == 5


def test_extract_truncated_frame() -> None:
    meta = default_frame_parser().parse(b"\x02\x00")
    assert meta["status"] == "truncated"
    assert "link" not in meta


def test_extract_unknown_ethertype() -> None:
    frame = bytes.fromhex("020000000002020000000001") + b"\x88\xb5"
    meta = default_frame_parser().parse(frame)
    assert meta["status"] == "unknown"
    assert meta["link"]["ethertype"] == 0x88B5


def test_extract_arp_request() -> None:
    frame = arp_frame(
        1,
        bytes.fromhex("020000000001"),
        "10.0.0.1",
        bytes(6),
        "10.0.0.2",
    )
    meta = default_frame_parser().parse(frame)
    assert meta["status"] == "ok"
    assert meta["arp"]["is_request"] is True
    assert meta["arp"]["sender_ip"] == "10.0.0.1"
    assert meta["arp"]["target_ip"] == "10.0.0.2"


def test_extract_icmp_echo_request() -> None:
    frame = icmp_frame(8, 0, 0x1234, 7, b"ping")
    meta = default_frame_parser().parse(frame)
    assert meta["status"] == "ok"
    icmp = meta["transport"]["icmp"]
    assert icmp["type"] == 8
    assert icmp["ident"] == 0x1234
    assert icmp["seq"] == 7
    assert icmp["payload_length"] == 4


def test_tcp_payload_excludes_ethernet_padding() -> None:
    frame = tcp_frame(1000, 2000, TCP_PSH_ACK, b"hello") + b"\x00" * 10
    meta = default_frame_parser().parse(frame)
    assert meta["status"] == "ok"
    assert meta["transport"]["tcp"]["payload_length"] == 5


def test_udp_payload_excludes_ethernet_padding() -> None:
    frame = udp_frame(b"abc") + b"\x00" * 10
    meta = default_frame_parser().parse(frame)
    assert meta["status"] == "ok"
    assert meta["transport"]["udp"]["payload_length"] == 3


def test_ip_length_longer_than_frame_marks_truncated() -> None:
    frame = tcp_frame(1000, 2000, TCP_PSH_ACK, b"hello")[:-2]
    meta = default_frame_parser().parse(frame)
    assert meta["status"] == "truncated"
    assert meta["transport"]["tcp"]["payload_length"] == 3


def test_fragmented_ipv4_is_not_parsed_as_transport() -> None:
    frame = bytearray(tcp_frame(1000, 2000, TCP_PSH_ACK, b"hello"))
    frame[14 + 6 : 14 + 8] = (0x2000).to_bytes(2, "big")  # MF
    meta = default_frame_parser().parse(bytes(frame))
    assert meta["status"] == "fragmented"
    assert "transport" not in meta


def test_captured_payload_offsets_point_into_frame() -> None:
    frame = tcp_frame(1000, 2000, TCP_PSH_ACK, b"hello")
    tcp = default_frame_parser().parse(
        frame,
        is_include_payload=True,
    )["transport"]["tcp"]

    assert frame[tcp["payload_offset"] :][: tcp["payload_length"]] == b"hello"
