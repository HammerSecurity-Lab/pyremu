"""ICMPv6 按协议定义编解码、校验和与字段定位的用例."""

from __future__ import annotations

from pyremu.proto_diff.fuzz.fields import field_locator
from pyremu.proto_diff.protocols.eth import default_frame_parser
from pyremu.proto_diff.protocols.eth.frames import (
    DEFAULT_IPV6_DST,
    DEFAULT_IPV6_SRC,
    ipv6_frame,
)
from pyremu.proto_diff.protocols.icmp.frames import (
    icmpv6_echo_frame,
    icmpv6_neighbor_frame,
)
from pyremu.proto_diff.protocols.icmp.phase import (
    icmp_mutations,
    icmp_phase,
)
from pyremu.proto_diff.protocols.schema import LayerEncoder
from pyremu.proto_diff.protocols.schema.checksum import ChecksumVerifier
from pyremu.proto_diff.protocols.schema.runtime import parse_named_layer

_TARGET = bytes.fromhex("fe800000000000000000000000000002")
_OPTIONS = b"\x01\x01" + bytes(6)


def _pseudo(length: int) -> bytes:
    return (
        DEFAULT_IPV6_SRC
        + DEFAULT_IPV6_DST
        + length.to_bytes(4, "big")
        + b"\x00\x00\x00\x3a"
    )


def test_icmpv6_echo_schema_codec_roundtrip_and_checksum() -> None:
    payload = b"ping"
    pseudo = _pseudo(8 + len(payload))
    message = LayerEncoder("icmpv6").encode(
        {"type": 128, "code": 0, "ident": 0x1234, "seq": 7},
        payload,
        pseudo,
    )
    values, status = parse_named_layer("icmpv6", message, 0, len(message))
    assert status == "ok"
    assert values is not None
    assert values["type"] == 128
    assert values["ident"] == 0x1234
    assert values["seq"] == 7
    assert values["payload_length"] == len(payload)
    verifier = ChecksumVerifier("icmpv6")
    assert verifier.verify(message, 0, len(message), pseudo) is None
    corrupted = bytearray(message)
    corrupted[2] ^= 0xFF
    assert verifier.verify(bytes(corrupted), 0, len(corrupted), pseudo) == (
        "icmpv6.checksum"
    )


def test_icmpv6_error_schema_codec_roundtrip() -> None:
    payload = b"quote"
    pseudo = _pseudo(8 + len(payload))
    message = LayerEncoder("icmpv6").encode(
        {"type": 1, "code": 4},
        payload,
        pseudo,
    )
    values, status = parse_named_layer("icmpv6", message, 0, len(message))
    assert status == "ok"
    assert values is not None
    assert values["type"] == 1
    assert values["code"] == 4
    assert "ident" not in values
    assert values["payload_offset"] == 8
    assert values["payload_length"] == len(payload)
    verifier = ChecksumVerifier("icmpv6")
    assert verifier.verify(message, 0, len(message), pseudo) is None
    frame = ipv6_frame(58, message)
    assert field_locator("icmpv6.payload")(frame) == (62, len(payload))


def test_icmpv6_neighbor_schema_codec_roundtrip() -> None:
    pseudo = _pseudo(24 + len(_OPTIONS))
    message = LayerEncoder("icmpv6").encode(
        {
            "type": 136,
            "code": 0,
            "flags": 0x20,
            "target": _TARGET,
        },
        _OPTIONS,
        pseudo,
    )
    values, status = parse_named_layer("icmpv6", message, 0, len(message))
    assert status == "ok"
    assert values is not None
    assert values["type"] == 136
    assert values["flags"] == 0x20
    assert values["target"] == ("fe80:0000:0000:0000:0000:0000:0000:0002")
    assert values["options_offset"] == 24
    assert values["options_length"] == len(_OPTIONS)
    assert values["payload_offset"] == 8
    assert values["payload_length"] == 16 + len(_OPTIONS)
    verifier = ChecksumVerifier("icmpv6")
    assert verifier.verify(message, 0, len(message), pseudo) is None


def test_icmpv6_frame_builders_use_schema_encoder() -> None:
    payload = b"ping"
    echo = icmpv6_echo_frame(128, 0, 0x1234, 7, payload)
    expected = LayerEncoder("icmpv6").encode(
        {"type": 128, "code": 0, "ident": 0x1234, "seq": 7},
        payload,
        _pseudo(8 + len(payload)),
    )
    assert echo == ipv6_frame(58, expected)
    assert default_frame_parser().parse(echo)["status"] == "ok"

    neighbor = icmpv6_neighbor_frame(136, _TARGET, flags=0x20)
    expected_neighbor = LayerEncoder("icmpv6").encode(
        {"type": 136, "code": 0, "flags": 0x20, "target": _TARGET},
        b"",
        _pseudo(24),
    )
    assert neighbor == ipv6_frame(58, expected_neighbor)
    meta = default_frame_parser().parse(neighbor)
    assert meta["status"] == "ok"
    assert meta["transport"]["icmpv6"]["flags"] == 0x20


def test_icmpv6_field_locator_and_phase_use_schema() -> None:
    echo = icmpv6_echo_frame(128, 0, 0x1234, 7, b"ping")
    assert field_locator("icmpv6.type")(echo) == (54, 1)
    assert field_locator("icmpv6.code")(echo) == (55, 1)
    assert field_locator("icmpv6.checksum")(echo) == (56, 2)
    assert field_locator("icmpv6.id")(echo) == (58, 2)
    assert field_locator("icmpv6.seq")(echo) == (60, 2)
    assert field_locator("icmpv6.payload")(echo) == (62, 4)
    assert field_locator("icmpv6.flags")(echo) is None
    assert field_locator("icmpv6.target")(echo) is None
    assert field_locator("icmpv6.options")(echo) is None
    assert icmp_phase(echo) == "start"
    assert icmp_phase(icmpv6_echo_frame(129, 0, 0x1234, 7, b"ping")) == ("end")

    neighbor = icmpv6_neighbor_frame(136, _TARGET, flags=0x20, options=_OPTIONS)
    assert field_locator("icmpv6.id")(neighbor) is None
    assert field_locator("icmpv6.flags")(neighbor) == (58, 1)
    assert field_locator("icmpv6.target")(neighbor) == (62, 16)
    assert field_locator("icmpv6.options")(neighbor) == (78, 8)
    assert field_locator("icmpv6.payload")(neighbor) == (62, 24)
    assert icmp_phase(icmpv6_neighbor_frame(135, _TARGET)) == "start"
    assert icmp_phase(neighbor) == "end"
    labels = {label for label, _frame in icmp_mutations(neighbor, "end")}
    assert "icmpv6.type=128" in labels
    assert "icmpv6.code=1" in labels
