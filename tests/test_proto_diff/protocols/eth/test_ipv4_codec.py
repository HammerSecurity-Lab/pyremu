"""IPv4 按协议定义编解码、首部校验和与字段定位的用例."""

from __future__ import annotations

from pyremu.proto_diff.fuzz.fields import field_locator
from pyremu.proto_diff.protocols.eth import default_frame_parser
from pyremu.proto_diff.protocols.eth.frames import (
    DEFAULT_IPV4_DST,
    DEFAULT_IPV4_SRC,
    eth_ipv4,
)
from pyremu.proto_diff.protocols.schema import LayerEncoder
from pyremu.proto_diff.protocols.schema.checksum import ChecksumVerifier
from pyremu.proto_diff.protocols.schema.runtime import parse_named_layer


def _message(protocol: int = 17, **overrides: object) -> dict:
    message = {
        "version": 4,
        "ihl": 20,
        "dscp_ecn": 0,
        "id": 1,
        "flags": 2,
        "frag_offset": 0,
        "ttl": 64,
        "protocol": protocol,
        "src": DEFAULT_IPV4_SRC.to_bytes(4, "big"),
        "dst": DEFAULT_IPV4_DST.to_bytes(4, "big"),
    }
    message.update(overrides)
    return message


def test_ipv4_schema_codec_roundtrip_and_header_checksum() -> None:
    body = b"abc"
    header = LayerEncoder("ipv4").encode(_message(), body)
    assert header[0] == 0x45
    assert int.from_bytes(header[2:4], "big") == 20 + len(body)
    values, status = parse_named_layer("ipv4", header, 0, len(header))
    assert status == "ok"
    assert values is not None
    assert values["total_length"] == 20 + len(body)
    assert values["options_length"] == 0
    assert values["payload_offset"] == 20
    assert values["payload_length"] == len(body)
    verifier = ChecksumVerifier("ipv4")
    assert verifier.verify(header, 0, 20) is None
    corrupted = bytearray(header)
    corrupted[10] ^= 0xFF
    assert verifier.verify(bytes(corrupted), 0, 20) == "ipv4.header"
    payload_changed = bytearray(header)
    payload_changed[20] ^= 0xFF
    assert verifier.verify(bytes(payload_changed), 0, 20) is None


def test_ipv4_schema_codec_encodes_options() -> None:
    options = b"\x01\x01\x01\x00"
    header = LayerEncoder("ipv4").encode(
        _message(ihl=24, options=options),
        b"abc",
    )
    assert header[0] == 0x46
    assert header[20:24] == options
    assert int.from_bytes(header[2:4], "big") == 24 + 3
    values, status = parse_named_layer("ipv4", header, 0, len(header))
    assert status == "ok"
    assert values is not None
    assert values["options_length"] == 4
    assert ChecksumVerifier("ipv4").verify(header, 0, 24) is None


def test_ipv4_frame_builder_uses_schema_encoder() -> None:
    body = b"abc"
    frame = eth_ipv4(253, body)
    header = LayerEncoder("ipv4").encode(_message(253), body)
    assert frame[14:] == header
    meta = default_frame_parser().parse(frame)
    assert meta["status"] == "ok"
    assert meta["ip"]["v4"]["total_length"] == 20 + len(body)


def test_ipv4_field_locator_derives_spans_from_schema() -> None:
    frame = eth_ipv4(253, b"abc")
    assert field_locator("ipv4.version_ihl")(frame) == (14, 1)
    assert field_locator("ipv4.length")(frame) == (16, 2)
    assert field_locator("ipv4.flags")(frame) == (20, 2)
    assert field_locator("ipv4.frag_offset")(frame) == (20, 2)
    assert field_locator("ipv4.checksum")(frame) == (24, 2)
    assert field_locator("ipv4.src")(frame) == (26, 4)
    assert field_locator("ipv4.dst")(frame) == (30, 4)
    assert field_locator("ipv4.options")(frame) is None
    assert field_locator("ipv4.payload")(frame) == (34, 3)
