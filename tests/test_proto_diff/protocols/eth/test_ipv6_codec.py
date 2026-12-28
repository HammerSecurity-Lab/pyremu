"""IPv6 按协议定义编解码与字段定位的用例."""

from __future__ import annotations

from pyremu.proto_diff.fuzz.fields import field_locator
from pyremu.proto_diff.protocols.eth import default_frame_parser
from pyremu.proto_diff.protocols.eth.fields import ipv6_layout
from pyremu.proto_diff.protocols.eth.frames import (
    DEFAULT_DST_MAC,
    DEFAULT_IPV6_DST,
    DEFAULT_IPV6_SRC,
    DEFAULT_SRC_MAC,
    eth_header,
    ipv6_frame,
)
from pyremu.proto_diff.protocols.schema import LayerEncoder
from pyremu.proto_diff.protocols.schema.runtime import parse_named_layer


def _encode(body: bytes) -> bytes:
    return LayerEncoder("ipv6").encode(
        {
            "version": 6,
            "traffic_class": 0,
            "flow_label": 0,
            "next_header": 253,
            "hop_limit": 64,
            "src": DEFAULT_IPV6_SRC,
            "dst": DEFAULT_IPV6_DST,
        },
        body,
    )


def test_ipv6_schema_codec_roundtrip() -> None:
    body = b"abc"
    header = _encode(body)
    assert len(header) == 43
    values, status = parse_named_layer("ipv6", header, 0, len(header))
    assert status == "ok"
    assert values is not None
    assert values["traffic_class"] == 0
    assert values["flow_label"] == 0
    assert values["payload_length"] == len(body)
    assert values["next_header"] == 253
    assert values["hop_limit"] == 64
    assert values["src"] == "0000:0000:0000:0000:0000:0000:0000:0001"
    assert values["dst"] == "0000:0000:0000:0000:0000:0000:0000:0002"


def test_ipv6_frame_builder_uses_schema_encoder() -> None:
    body = b"abc"
    frame = ipv6_frame(253, body)
    expected = eth_header(DEFAULT_DST_MAC, DEFAULT_SRC_MAC, 0x86DD) + _encode(
        body
    )
    assert frame == expected
    meta = default_frame_parser().parse(frame)
    assert meta["status"] == "ok"
    assert meta["ip"]["v6"]["payload_length"] == len(body)


def test_ipv6_field_locator_derives_base_spans_from_schema() -> None:
    frame = ipv6_frame(253, b"abc")
    assert field_locator("ipv6.version_flow")(frame) == (14, 4)
    assert field_locator("ipv6.payload_length")(frame) == (18, 2)
    assert field_locator("ipv6.next_header")(frame) == (20, 1)
    assert field_locator("ipv6.hop_limit")(frame) == (21, 1)
    assert field_locator("ipv6.src")(frame) == (22, 16)
    assert field_locator("ipv6.dst")(frame) == (38, 16)
    assert field_locator("ipv6.payload")(frame) == (54, 3)
    assert field_locator("ipv6.extension_headers")(frame) is None
    assert field_locator("ipv6.fragment_header")(frame) is None
    assert field_locator("ipv6.fragment_offset")(frame) is None


def test_ipv6_layout_follows_schema_extension_chain() -> None:
    hop_by_hop = bytes((44, 0)) + bytes(6)
    fragment = bytes((17, 0, 0, 0, 0, 0, 0, 1))
    udp = b"\x04\x57\x08\xae\x00\x08\x00\x00"
    frame = ipv6_frame(0, hop_by_hop + fragment + udp)
    layout = ipv6_layout(frame)
    assert layout is not None
    assert layout.protocol == 17
    assert layout.transport_start == 70
    assert layout.extension_span == (54, 16)
    assert layout.fragment_span == (62, 8)
    assert field_locator("ipv6.extension_headers")(frame) == (54, 16)
    assert field_locator("ipv6.fragment_header")(frame) == (62, 8)
    assert field_locator("ipv6.fragment_offset")(frame) == (64, 2)
