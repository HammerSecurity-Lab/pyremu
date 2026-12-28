"""传输层专项测试: TCP、UDP、ICMP 与 L2CAP."""

from __future__ import annotations

from pyremu.proto_diff.protocols import ble, eth
from pyremu.proto_diff.protocols.icmp.frames import icmp_frame
from pyremu.proto_diff.protocols.tcp.frames import tcp_frame
from pyremu.proto_diff.protocols.udp.frames import udp_frame


def _transport(frame: bytes, name: str, protocol: str) -> dict:
    meta = eth.default_frame_parser().parse(frame)
    assert meta["status"] == "ok", meta
    assert meta["ip"]["v4"]["protocol"] == protocol
    return meta["transport"][name]


def test_tcp_header_fields() -> None:
    tcp = _transport(tcp_frame(100, 200, 0x18, b"abc"), "tcp", 6)

    assert tcp["src_port"] == 1234
    assert tcp["dst_port"] == 5678
    assert tcp["seq"] == 100
    assert tcp["ack"] == 200
    assert tcp["flags"] == 0x18
    assert tcp["payload_length"] == 3


def test_udp_header_fields() -> None:
    udp = _transport(
        udp_frame(b"abc", src_port=1111, dst_port=2222),
        "udp",
        17,
    )

    assert udp["src_port"] == 1111
    assert udp["dst_port"] == 2222
    assert udp["length"] == 11
    assert udp["payload_length"] == 3


def test_icmp_header_fields() -> None:
    icmp = _transport(
        icmp_frame(8, 0, 0x1234, 7, b"ping"),
        "icmp",
        1,
    )

    assert icmp["type"] == 8
    assert icmp["code"] == 0
    assert icmp["ident"] == 0x1234
    assert icmp["seq"] == 7
    assert icmp["payload_length"] == 4


def test_l2cap_header_fields() -> None:
    frame = ble.acl_packet(0x40, b"\x03\x00\x04\x00abc")

    meta = ble.default_frame_parser().parse(frame)

    assert meta["status"] == "ok"
    assert meta["l2cap"]["length"] == 3
    assert meta["l2cap"]["cid"] == 4
    assert meta["l2cap"]["payload_length"] == 3
