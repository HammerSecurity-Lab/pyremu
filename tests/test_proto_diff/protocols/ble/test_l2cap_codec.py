"""L2CAP 按协议定义编解码与字段定位的用例."""

from __future__ import annotations

from pyremu.proto_diff.fuzz.fields import field_locator
from pyremu.proto_diff.protocols import ble
from pyremu.proto_diff.protocols.ble.tunnel import build_frame
from pyremu.proto_diff.protocols.schema import LayerEncoder
from pyremu.proto_diff.protocols.schema.runtime import parse_named_layer


def _l2cap(cid: int, payload: bytes) -> bytes:
    return (
        len(payload).to_bytes(2, "little") + cid.to_bytes(2, "little") + payload
    )


def test_l2cap_schema_codec_roundtrip() -> None:
    segment = _l2cap(0x40, b"abc")
    assert LayerEncoder("l2cap").encode({"cid": 0x40}, b"abc") == segment
    values, status = parse_named_layer("l2cap", segment, 0, len(segment))
    assert status == "ok"
    assert values is not None
    assert values["length"] == 3
    assert values["cid"] == 0x40
    assert values["payload_offset"] == 4
    assert values["payload_length"] == 3


def test_l2cap_signaling_fields_are_parsed_from_schema() -> None:
    signaling = b"\x02\x07\x04\x00\x01\x02\x03\x04"
    segment = _l2cap(1, signaling)
    values, status = parse_named_layer("l2cap", segment, 0, len(segment))
    assert status == "ok"
    assert values is not None
    assert values["signaling"]["code"] == 2
    assert values["signaling"]["ident"] == 7
    assert values["signaling"]["length"] == 4


def test_l2cap_signaling_schema_codec_roundtrip() -> None:
    parameters = b"\x01\x02"
    segment = LayerEncoder("l2cap").encode(
        {"cid": 1, "code": 2, "ident": 7},
        parameters,
    )
    assert segment == _l2cap(1, b"\x02\x07\x02\x00" + parameters)
    values, status = parse_named_layer("l2cap", segment, 0, len(segment))
    assert status == "ok"
    assert values is not None
    assert values["length"] == 4 + len(parameters)
    assert values["signaling"]["code"] == 2
    assert values["signaling"]["ident"] == 7
    assert values["signaling"]["length"] == len(parameters)


def test_l2cap_short_signaling_is_truncated() -> None:
    segment = _l2cap(1, b"")
    values, status = parse_named_layer("l2cap", segment, 0, len(segment))
    assert status == "truncated"
    assert values is None
    invalid = b"\x03\x00\x01\x00\x02\x07\x00\x00"
    values, status = parse_named_layer("l2cap", invalid, 0, len(invalid))
    assert status == "truncated"
    assert values is None
    overlong = b"\x04\x00\x01\x00\x02\x07\x01\x00"
    values, status = parse_named_layer(
        "l2cap",
        overlong,
        0,
        len(overlong),
    )
    assert status == "truncated"
    assert values is None


def test_l2cap_field_locator_uses_schema_and_tunnel() -> None:
    payload = b"\x02\x07\x04\x00\x01\x02\x03\x04"
    segment = _l2cap(1, payload)
    raw = ble.acl_packet(0x40, segment)
    assert field_locator("l2cap.length")(raw) == (5, 2)
    assert field_locator("l2cap.cid")(raw) == (7, 2)
    assert field_locator("l2cap.payload")(raw) == (9, 8)
    assert field_locator("l2cap.signaling_code")(raw) == (9, 1)
    assert field_locator("l2cap.signaling_ident")(raw) == (10, 1)
    assert field_locator("l2cap.signaling_length")(raw) == (11, 2)

    data = ble.acl_packet(0x40, _l2cap(0x40, b"abc"))
    assert field_locator("l2cap.signaling_code")(data) is None

    dst = bytes.fromhex("020000000002")
    src = bytes.fromhex("020000000001")
    tunneled = build_frame(raw, dst, src)
    assert field_locator("l2cap.length")(tunneled) == (19, 2)
    assert field_locator("l2cap.cid")(tunneled) == (21, 2)
    assert field_locator("l2cap.signaling_code")(tunneled) == (23, 1)
    assert field_locator("l2cap.signaling_length")(tunneled) == (25, 2)
