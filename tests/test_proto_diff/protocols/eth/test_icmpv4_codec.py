"""ICMPv4 按协议定义编解码、校验和与字段定位的用例."""

from __future__ import annotations

from pyremu.proto_diff.fuzz.fields import field_locator
from pyremu.proto_diff.protocols.eth import default_frame_parser
from pyremu.proto_diff.protocols.icmp.frames import icmp_frame
from pyremu.proto_diff.protocols.icmp.phase import (
    icmp_mutations,
    icmp_phase,
)
from pyremu.proto_diff.protocols.schema import LayerEncoder
from pyremu.proto_diff.protocols.schema.checksum import ChecksumVerifier
from pyremu.proto_diff.protocols.schema.runtime import parse_named_layer


def _encode(payload: bytes) -> bytes:
    return LayerEncoder("icmpv4").encode(
        {"type": 8, "code": 0, "ident": 0x1234, "seq": 7},
        payload,
    )


def test_icmpv4_schema_codec_roundtrip_and_checksum() -> None:
    payload = b"ping"
    message = _encode(payload)
    assert len(message) == 8 + len(payload)
    values, status = parse_named_layer("icmpv4", message, 0, len(message))
    assert status == "ok"
    assert values is not None
    assert values["type"] == 8
    assert values["ident"] == 0x1234
    assert values["seq"] == 7
    assert values["payload_length"] == len(payload)
    verifier = ChecksumVerifier("icmpv4")
    assert verifier.verify(message, 0, len(message)) is None
    corrupted = bytearray(message)
    corrupted[2] ^= 0xFF
    assert verifier.verify(bytes(corrupted), 0, len(corrupted)) == (
        "icmp.checksum"
    )


def test_icmpv4_error_schema_codec_roundtrip() -> None:
    payload = b"quote"
    message = LayerEncoder("icmpv4").encode(
        {"type": 3, "code": 1, "rest": 0x01020304},
        payload,
    )
    values, status = parse_named_layer("icmpv4", message, 0, len(message))
    assert status == "ok"
    assert values is not None
    assert values["type"] == 3
    assert values["code"] == 1
    assert "ident" not in values
    assert values["payload_offset"] == 8
    assert values["payload_length"] == len(payload)
    verifier = ChecksumVerifier("icmpv4")
    assert verifier.verify(message, 0, len(message)) is None


def test_icmpv4_frame_builder_uses_schema_encoder() -> None:
    payload = b"ping"
    frame = icmp_frame(8, 0, 0x1234, 7, payload)
    assert frame[34:] == _encode(payload)
    meta = default_frame_parser().parse(frame)
    assert meta["status"] == "ok"
    assert meta["transport"]["icmp"]["payload_length"] == len(payload)


def test_icmpv4_field_locator_and_phase_use_schema() -> None:
    frame = icmp_frame(8, 0, 0x1234, 7, b"ping")
    assert field_locator("icmp.type")(frame) == (34, 1)
    assert field_locator("icmp.code")(frame) == (35, 1)
    assert field_locator("icmp.checksum")(frame) == (36, 2)
    assert field_locator("icmp.id")(frame) == (38, 2)
    assert field_locator("icmp.seq")(frame) == (40, 2)
    assert field_locator("icmp.payload")(frame) == (42, 4)
    empty = icmp_frame(8, 0, 0x1234, 7)
    assert field_locator("icmp.payload")(empty) is None
    assert icmp_phase(frame) == "start"
    assert icmp_phase(icmp_frame(0, 0, 0x1234, 7, b"ping")) == "end"
    labels = {label for label, _frame in icmp_mutations(frame, "start")}
    assert "icmp.type=0" in labels
    assert "icmp.code=1" in labels
