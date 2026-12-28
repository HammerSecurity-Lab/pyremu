"""报文头提取的用例."""

from __future__ import annotations

from pyremu.proto_diff.protocols.arp.frames import arp_frame
from pyremu.proto_diff.protocols.eth import default_frame_parser
from pyremu.proto_diff.protocols.icmp.frames import (
    icmp_frame,
    icmpv6_echo_frame,
    icmpv6_neighbor_frame,
)
from pyremu.proto_diff.protocols.tcp.frames import tcp_frame
from pyremu.proto_diff.protocols.udp.frames import udp6_frame, udp_frame
from pyremu.utils.checksum import checksum16
from tests.test_proto_diff.helpers import TCP_PSH_ACK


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


def _corrupted(frame: bytes, offset: int) -> bytes:
    data = bytearray(frame)
    data[offset] ^= 0xFF
    return bytes(data)


def test_integrity_reports_ipv4_and_tcp_checksum_errors() -> None:
    parser = default_frame_parser()
    frame = tcp_frame(1000, 2000, TCP_PSH_ACK, b"hello")
    assert "integrity_errors" not in parser.parse(frame)
    ip_meta = parser.parse(_corrupted(frame, 24))
    assert ip_meta["status"] == "ok"
    assert ip_meta["integrity_errors"] == ["ipv4.header"]
    tcp_meta = parser.parse(_corrupted(frame, 50))
    assert tcp_meta["status"] == "ok"
    assert tcp_meta["integrity_errors"] == ["tcp.checksum"]


def test_integrity_reports_udp_checksum_errors() -> None:
    parser = default_frame_parser()
    ipv4 = udp_frame(b"abc")
    assert parser.parse(_corrupted(ipv4, 40))["integrity_errors"] == [
        "udp.checksum"
    ]
    ipv6 = udp6_frame(b"abc")
    assert parser.parse(_corrupted(ipv6, 60))["integrity_errors"] == [
        "udp.checksum"
    ]


def test_integrity_reports_icmp_checksum_errors() -> None:
    parser = default_frame_parser()
    icmp = icmp_frame(8, 0, 0x1234, 7, b"ping")
    assert parser.parse(_corrupted(icmp, 36))["integrity_errors"] == [
        "icmp.checksum"
    ]
    icmpv6 = icmpv6_echo_frame(128, 0, 1, 7, b"ping")
    assert parser.parse(_corrupted(icmpv6, 56))["integrity_errors"] == [
        "icmpv6.checksum"
    ]


def test_integrity_reports_malformed_ipv4_options() -> None:
    frame = bytearray(tcp_frame(1000, 2000, TCP_PSH_ACK, b"hello"))
    options = b"\x02\x00\x01\x00"
    frame[34:34] = options
    frame[14] = (frame[14] & 0xF0) | 6
    frame[16:18] = (
        int.from_bytes(frame[16:18], "big") + len(options)
    ).to_bytes(2, "big")
    frame[24:26] = b"\x00\x00"
    frame[24:26] = checksum16(frame[14:38]).to_bytes(2, "big")
    meta = default_frame_parser().parse(bytes(frame))
    assert meta["status"] == "ok"
    assert meta["integrity_errors"] == ["ipv4.options"]


def test_integrity_reports_malformed_tcp_options() -> None:
    frame = bytearray(tcp_frame(1000, 2000, TCP_PSH_ACK, b"hello"))
    options = b"\x02\x00\x01\x01"
    frame[54:54] = options
    frame[14 + 20 + 12] = 6 << 4
    frame[16:18] = (
        int.from_bytes(frame[16:18], "big") + len(options)
    ).to_bytes(2, "big")
    frame[24:26] = b"\x00\x00"
    frame[24:26] = checksum16(frame[14:34]).to_bytes(2, "big")
    meta = default_frame_parser().parse(bytes(frame))
    assert meta["status"] == "ok"
    assert meta["integrity_errors"] == ["tcp.options"]


def test_integrity_reports_malformed_neighbor_options() -> None:
    target = bytes.fromhex("fe800000000000000000000000000002")
    parser = default_frame_parser()
    valid = icmpv6_neighbor_frame(
        136,
        target,
        options=b"\x01\x01" + bytes(6),
    )
    assert "integrity_errors" not in parser.parse(valid)
    invalid = icmpv6_neighbor_frame(
        136,
        target,
        options=b"\x01\x00" + bytes(6),
    )
    assert parser.parse(invalid)["integrity_errors"] == ["icmpv6.options"]


def test_integrity_reports_malformed_ipv6_extension_options() -> None:
    frame = bytearray(udp6_frame(b"abc"))
    hop_by_hop = bytes([17, 0, 1, 255]) + bytes(4)
    frame[54:54] = hop_by_hop
    frame[18:20] = (len(hop_by_hop) + 11).to_bytes(2, "big")
    frame[14 + 6] = 0
    meta = default_frame_parser().parse(bytes(frame))
    assert meta["status"] == "ok"
    assert meta["integrity_errors"] == ["ipv6.options"]


def test_integrity_reports_misplaced_ipv6_hop_by_hop() -> None:
    frame = bytearray(udp6_frame(b"abc"))
    destination = bytes([0, 0]) + bytes(6)
    hop_by_hop = bytes([17, 0]) + bytes(6)
    frame[54:54] = destination + hop_by_hop
    frame[18:20] = (16 + 11).to_bytes(2, "big")
    frame[14 + 6] = 60
    meta = default_frame_parser().parse(bytes(frame))
    assert meta["status"] == "ok"
    assert meta["integrity_errors"] == ["ipv6.hop_by_hop"]
