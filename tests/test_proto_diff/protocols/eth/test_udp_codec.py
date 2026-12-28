# SPDX-LICENSE-IDENTIFIER: MIT
"""UDP 按协议定义编解码、校验和与字段定位的用例."""

from __future__ import annotations

from pyremu.proto_diff.fuzz.fields import field_locator
from pyremu.proto_diff.protocols.eth import default_frame_parser
from pyremu.proto_diff.protocols.schema import LayerEncoder
from pyremu.proto_diff.protocols.schema.checksum import ChecksumVerifier
from pyremu.proto_diff.protocols.schema.runtime import parse_named_layer
from pyremu.proto_diff.protocols.udp.frames import udp6_frame, udp_frame


def _ipv4_pseudo(length: int) -> bytes:
    return (
        (0x0A000001).to_bytes(4, "big")
        + (0x0A000002).to_bytes(4, "big")
        + b"\x00\x11"
        + length.to_bytes(2, "big")
    )


def test_udp_schema_codec_roundtrip_and_checksum() -> None:
    payload = b"abc"
    pseudo = _ipv4_pseudo(8 + len(payload))
    segment = LayerEncoder("udp").encode(
        {"src_port": 1111, "dst_port": 2222},
        payload,
        pseudo,
    )
    values, status = parse_named_layer("udp", segment, 0, len(segment))
    assert status == "ok"
    assert values is not None
    assert values["src_port"] == 1111
    assert values["dst_port"] == 2222
    assert values["length"] == 8 + len(payload)
    assert values["payload_length"] == len(payload)
    verifier = ChecksumVerifier("udp")
    assert verifier.verify(segment, 0, len(segment), pseudo) is None
    corrupted = bytearray(segment)
    corrupted[6] ^= 0xFF
    assert verifier.verify(bytes(corrupted), 0, len(corrupted), pseudo) == (
        "udp.checksum"
    )


def test_udp_frame_builders_use_schema_encoder() -> None:
    payload = b"abc"
    frame = udp_frame(payload, src_port=123, dst_port=456)
    segment = frame[34:]
    expected = LayerEncoder("udp").encode(
        {"src_port": 123, "dst_port": 456},
        payload,
        _ipv4_pseudo(8 + len(payload)),
    )
    assert segment == expected
    assert default_frame_parser().parse(frame)["status"] == "ok"

    frame6 = udp6_frame(payload)
    meta6 = default_frame_parser().parse(frame6)
    assert meta6["status"] == "ok"
    assert meta6["transport"]["udp"]["length"] == 8 + len(payload)


def test_udp_field_locator_derives_spans_from_schema() -> None:
    frame = udp_frame(b"abc")
    assert field_locator("udp.src_port")(frame) == (34, 2)
    assert field_locator("udp.dst_port")(frame) == (36, 2)
    assert field_locator("udp.length")(frame) == (38, 2)
    assert field_locator("udp.checksum")(frame) == (40, 2)
    assert field_locator("udp.payload")(frame) == (42, 3)
    frame6 = udp6_frame(b"abc")
    assert field_locator("udp.payload")(frame6) == (62, 3)
