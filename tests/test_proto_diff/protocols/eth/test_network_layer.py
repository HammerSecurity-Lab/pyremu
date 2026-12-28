"""网络层专项测试: IPv4 与 IPv6 头."""

from __future__ import annotations

import struct

from pyremu.proto_diff.fuzz.fields import protocol_fields
from pyremu.proto_diff.protocols import eth
from pyremu.proto_diff.protocols.eth.fragment import (
    Ipv4FragmentReassembler,
    Ipv6FragmentReassembler,
)
from pyremu.proto_diff.protocols.eth.frames import (
    DEFAULT_DST_MAC,
    DEFAULT_IPV4_DST,
    DEFAULT_IPV4_SRC,
    DEFAULT_SRC_MAC,
    eth_header,
    ipv6_frame,
)
from pyremu.proto_diff.protocols.icmp.frames import (
    icmpv6_echo_frame,
    icmpv6_neighbor_frame,
)
from pyremu.proto_diff.protocols.schema import LayerEncoder
from pyremu.proto_diff.protocols.udp.frames import udp6_frame, udp_frame


def _eth_ipv4(header: bytes, body: bytes) -> bytes:
    eth_header = (
        bytes.fromhex("020000000002")
        + bytes.fromhex("020000000001")
        + b"\x08\x00"
    )
    return eth_header + header + body


def test_ipv4_header_options_are_skipped() -> None:
    options = b"\x01\x01\x01\x00"
    udp = struct.pack("!HHHH", 1111, 2222, 11, 0) + b"abc"
    header = struct.pack(
        "!BBHHHBBHII",
        0x46,
        0,
        24 + len(udp),
        1,
        0,
        64,
        17,
        0,
        0x0A000001,
        0x0A000002,
    )
    meta = eth.default_frame_parser().parse(_eth_ipv4(header, options + udp))

    assert meta["status"] == "ok"
    assert meta["ip"]["v4"]["protocol"] == 17
    assert meta["ip"]["v4"]["options_length"] == 4
    assert meta["transport"]["udp"]["src_port"] == 1111
    assert meta["transport"]["udp"]["dst_port"] == 2222


def test_ipv4_fragment_has_no_transport_parse() -> None:
    udp = struct.pack("!HHHH", 1111, 2222, 11, 0) + b"abc"
    header = struct.pack(
        "!BBHHHBBHII",
        0x45,
        0,
        20 + len(udp),
        1,
        0x2000,
        64,
        17,
        0,
        0x0A000001,
        0x0A000002,
    )
    meta = eth.default_frame_parser().parse(_eth_ipv4(header, udp))

    assert meta["status"] == "fragmented"
    assert meta["ip"]["v4"]["flags"] == 1
    assert "transport" not in meta


def test_ipv4_total_length_beyond_frame_is_truncated() -> None:
    frame = udp_frame(b"abc")
    # 把 IPv4 total_length 改得比实际帧更大.
    frame = frame[:16] + (200).to_bytes(2, "big") + frame[18:]

    meta = eth.default_frame_parser().parse(frame)

    assert meta["status"] == "truncated"
    assert meta["ip"]["v4"]["total_length"] == 200


def test_ipv4_version_mismatch_is_rejected() -> None:
    frame = bytearray(udp_frame(b"abc"))
    frame[14] = (6 << 4) | 5
    meta = eth.default_frame_parser().parse(bytes(frame))
    assert meta["status"] == "unsupported"
    assert "ip" not in meta


def test_ipv6_udp_header_is_parsed() -> None:
    meta = eth.default_frame_parser().parse(udp6_frame(b"abc"))

    assert meta["status"] == "ok"
    assert meta["link"]["ethertype"] == 0x86DD
    assert meta["ip"]["v6"]["traffic_class"] == 0
    assert meta["ip"]["v6"]["next_header"] == 17
    assert meta["ip"]["v6"]["payload_length"] == 11
    assert meta["transport"]["udp"]["length"] == 11


def test_ipv6_payload_length_beyond_frame_is_truncated() -> None:
    frame = udp6_frame(b"abc")
    frame = frame[:18] + (200).to_bytes(2, "big") + frame[20:]

    meta = eth.default_frame_parser().parse(frame)

    assert meta["status"] == "truncated"
    assert meta["ip"]["v6"]["payload_length"] == 200


def _ipv6_fragment_frame(
    *,
    fragment_offset: int,
    is_more: bool,
    identification: int,
    payload: bytes,
) -> bytes:
    eth_header = (
        bytes.fromhex("020000000002")
        + bytes.fromhex("020000000001")
        + b"\x86\xdd"
    )
    fragment_field = (fragment_offset // 8) << 3 | int(is_more)
    fragment = (
        bytes([17, 0])
        + fragment_field.to_bytes(2, "big")
        + identification.to_bytes(4, "big")
    )
    ipv6 = (
        b"\x60\x00\x00\x00"
        + (len(fragment) + len(payload)).to_bytes(2, "big")
        + b"\x2c\x40"
        + bytes.fromhex("fe800000000000000000000000000001")
        + bytes.fromhex("fe800000000000000000000000000002")
    )
    return eth_header + ipv6 + fragment + payload


def _ipv4_fragment_frame(
    fragment_offset: int,
    is_more: bool,
    identification: int,
    payload: bytes,
) -> bytes:
    ip = LayerEncoder("ipv4").encode(
        {
            "version": 4,
            "ihl": 20,
            "dscp_ecn": 0,
            "id": identification,
            "flags": 1 if is_more else 0,
            "frag_offset": fragment_offset // 8,
            "ttl": 64,
            "protocol": 17,
            "src": DEFAULT_IPV4_SRC.to_bytes(4, "big"),
            "dst": DEFAULT_IPV4_DST.to_bytes(4, "big"),
        },
        payload,
    )
    return (
        eth_header(DEFAULT_DST_MAC, DEFAULT_SRC_MAC, 0x0800)
        + ip
    )


def test_ipv4_fragments_are_reassembled() -> None:
    reassembler = Ipv4FragmentReassembler()
    second = reassembler.add(
        _ipv4_fragment_frame(
            fragment_offset=8,
            is_more=False,
            identification=0x1234,
            payload=b"efgh",
        )
    )
    assert second is None
    first = reassembler.add(
        _ipv4_fragment_frame(
            fragment_offset=0,
            is_more=True,
            identification=0x1234,
            payload=b"abcdefgh",
        )
    )
    assert first is not None
    assert first.protocol == 17
    assert first.payload == b"abcdefgh" + b"efgh"


def test_ipv4_non_fragment_is_ignored() -> None:
    reassembler = Ipv4FragmentReassembler()
    frame = _ipv4_fragment_frame(
        fragment_offset=0,
        is_more=False,
        identification=0x1234,
        payload=b"abcd",
    )
    assert reassembler.add(frame) is None


def test_ipv6_fragments_are_reassembled() -> None:
    reassembler = Ipv6FragmentReassembler()
    second = reassembler.add(
        _ipv6_fragment_frame(
            fragment_offset=8,
            is_more=False,
            identification=0x1234,
            payload=b"efgh",
        )
    )
    assert second is None
    first = reassembler.add(
        _ipv6_fragment_frame(
            fragment_offset=0,
            is_more=True,
            identification=0x1234,
            payload=b"abcdefgh",
        )
    )
    assert first is not None
    assert first.next_header == 17
    assert first.payload == b"abcdefgh" + b"efgh"


def test_ipv6_extension_headers_reach_udp() -> None:
    """逐跳与目的选项扩展头按各自长度推进到传输层."""
    udp = struct.pack("!HHHH", 1111, 2222, 11, 0) + b"abc"
    hop_by_hop = struct.pack("!BB", 60, 0) + bytes(6)
    destination = struct.pack("!BB", 17, 1) + bytes(14)
    frame = ipv6_frame(0, hop_by_hop + destination + udp)

    meta = eth.default_frame_parser().parse(frame)

    assert meta["status"] == "ok"
    assert meta["ip"]["v6_ext"]["next_header"] == 17
    assert meta["ip"]["v6_ext"]["hdr_ext_len"] == 1
    assert meta["transport"]["udp"]["src_port"] == 1111
    assert meta["transport"]["udp"]["dst_port"] == 2222


def test_ipv6_truncated_extension_header_is_rejected() -> None:
    frame = ipv6_frame(0, b"\x11\x00\x00\x00")

    meta = eth.default_frame_parser().parse(frame)

    assert meta["status"] == "truncated"
    assert "transport" not in meta


def test_ipv6_fragment_header_is_parsed_without_transport() -> None:
    frame = _ipv6_fragment_frame(
        fragment_offset=8,
        is_more=False,
        identification=0x1234,
        payload=b"efgh",
    )

    meta = eth.default_frame_parser().parse(frame)

    assert meta["status"] == "fragmented"
    assert meta["ip"]["v6_fragment"]["next_header"] == 17
    assert meta["ip"]["v6_fragment"]["frag_offset"] == 1
    assert meta["ip"]["v6_fragment"]["more"] == 0
    assert "transport" not in meta


def test_ipv6_icmpv6_echo_and_neighbor_are_parsed() -> None:
    """IPv6 上的 ICMPv6 回显与邻居发现头进入传输层解析."""
    parser = eth.default_frame_parser()
    echo = parser.parse(icmpv6_echo_frame(128, 0, 0x1234, 7, b"abc"))
    assert echo["status"] == "ok"
    assert echo["ip"]["v6"]["next_header"] == 58
    assert echo["transport"]["icmpv6"]["type"] == 128
    assert echo["transport"]["icmpv6"]["ident"] == 0x1234
    assert echo["transport"]["icmpv6"]["seq"] == 7
    assert echo["transport"]["icmpv6"]["payload_length"] == 3

    target = bytes.fromhex("fe800000000000000000000000000002")
    neighbor = parser.parse(icmpv6_neighbor_frame(136, target, flags=0x20))
    assert neighbor["status"] == "ok"
    assert neighbor["transport"]["icmpv6"]["type"] == 136
    assert neighbor["transport"]["icmpv6"]["flags"] == 0x20
    assert neighbor["transport"]["icmpv6"]["target"] == (
        "fe80:0000:0000:0000:0000:0000:0000:0002"
    )


def test_icmpv6_fields_are_registered() -> None:
    """ICMPv6 的类型与邻居目标字段可被变异器定位."""
    fields = set(protocol_fields("icmpv6"))
    assert {"icmpv6.type", "icmpv6.target", "icmpv6.options"} <= fields
