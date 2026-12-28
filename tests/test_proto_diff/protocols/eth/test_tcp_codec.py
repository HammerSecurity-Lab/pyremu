"""TCP 按协议定义编解码、校验和与字段定位的用例."""

from __future__ import annotations

from pyremu.proto_diff.fuzz.fields import field_locator
from pyremu.proto_diff.protocols.eth import default_frame_parser
from pyremu.proto_diff.protocols.schema import LayerEncoder
from pyremu.proto_diff.protocols.schema.checksum import ChecksumVerifier
from pyremu.proto_diff.protocols.schema.runtime import parse_named_layer
from pyremu.proto_diff.protocols.tcp.frames import tcp_frame

_SRC_PORT = 1234
_DST_PORT = 5678
_SEQ = 1000
_ACK = 2000
_FLAGS = 0x18
_WINDOW = 1024


def _pseudo(length: int) -> bytes:
    return (
        (0x0A000001).to_bytes(4, "big")
        + (0x0A000002).to_bytes(4, "big")
        + b"\x00\x06"
        + length.to_bytes(2, "big")
    )


def _encode(payload: bytes) -> bytes:
    return LayerEncoder("tcp").encode(
        {
            "src_port": _SRC_PORT,
            "dst_port": _DST_PORT,
            "seq": _SEQ,
            "ack": _ACK,
            "flags": _FLAGS,
            "window": _WINDOW,
        },
        payload,
        _pseudo(20 + len(payload)),
    )


def test_tcp_schema_codec_roundtrip_and_checksum() -> None:
    payload = b"hello"
    pseudo = _pseudo(20 + len(payload))
    segment = _encode(payload)
    assert len(segment) == 25
    values, status = parse_named_layer("tcp", segment, 0, len(segment))
    assert status == "ok"
    assert values is not None
    assert values["src_port"] == _SRC_PORT
    assert values["dst_port"] == _DST_PORT
    assert values["data_offset"] == 20
    assert values["payload_length"] == len(payload)
    verifier = ChecksumVerifier("tcp")
    assert verifier.verify(segment, 0, len(segment), pseudo) is None
    corrupted = bytearray(segment)
    corrupted[16] ^= 0xFF
    assert verifier.verify(bytes(corrupted), 0, len(corrupted), pseudo) == (
        "tcp.checksum"
    )


def test_tcp_frame_builder_uses_schema_encoder() -> None:
    payload = b"hello"
    frame = tcp_frame(_SEQ, _ACK, _FLAGS, payload, window=_WINDOW)
    assert frame[34:] == _encode(payload)
    meta = default_frame_parser().parse(frame)
    assert meta["status"] == "ok"
    assert meta["transport"]["tcp"]["payload_length"] == len(payload)


def test_tcp_field_locator_derives_spans_from_schema() -> None:
    frame = tcp_frame(_SEQ, _ACK, _FLAGS, b"hello")
    assert field_locator("tcp.src_port")(frame) == (34, 2)
    assert field_locator("tcp.seq")(frame) == (38, 4)
    assert field_locator("tcp.data_offset")(frame) == (46, 1)
    assert field_locator("tcp.flags")(frame) == (47, 1)
    assert field_locator("tcp.urgent")(frame) == (52, 2)
    assert field_locator("tcp.options")(frame) is None
    assert field_locator("tcp.payload")(frame) == (54, 5)
