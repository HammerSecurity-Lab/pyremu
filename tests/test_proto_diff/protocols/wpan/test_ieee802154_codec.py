"""IEEE 802.15.4 按协议定义编解码与字段定位的用例."""

from __future__ import annotations

from pyremu.proto_diff.fuzz.fields import field_locator
from pyremu.proto_diff.protocols.ieee802154 import default_frame_parser
from pyremu.proto_diff.protocols.schema import LayerEncoder
from pyremu.proto_diff.protocols.schema.runtime import parse_named_layer

_FRAME = b"\x41\x88\x01\x34\x12\x02\x00\x01\x00zigbee"


def _encode(payload: bytes) -> bytes:
    return LayerEncoder("ieee802154").encode(
        {
            "frame_type": 1,
            "ack_request": 0,
            "pan_compression": 1,
            "dest_mode": 2,
            "src_mode": 2,
            "seq": 1,
            "dest_pan": 0x1234,
            "dest_addr": b"\x02\x00",
            "src_addr": b"\x01\x00",
        },
        payload,
    )


def test_ieee802154_schema_codec_roundtrip() -> None:
    payload = b"zigbee"
    frame = _encode(payload)
    assert frame == _FRAME
    values, status = parse_named_layer(
        "ieee802154",
        frame,
        0,
        len(frame),
    )
    assert status == "ok"
    assert values is not None
    assert values["frame_type"] == 1
    assert values["dest_pan"] == 0x1234
    assert values["dest_addr"] == "0200"
    assert values["src_addr"] == "0100"
    assert values["payload_length"] == len(payload)


def test_ieee802154_field_locator_derives_spans_from_schema() -> None:
    frame = _FRAME
    assert default_frame_parser().parse(frame)["status"] == "ok"
    assert field_locator("ieee802154.fcf")(frame) == (0, 2)
    assert field_locator("ieee802154.seq")(frame) == (2, 1)
    assert field_locator("ieee802154.payload")(frame) == (9, 6)
    header_only = _FRAME[:9]
    assert field_locator("ieee802154.payload")(header_only) is None
