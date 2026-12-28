"""HCI 按协议定义编解码与字段定位的用例."""

from __future__ import annotations

from pyremu.proto_diff.fuzz.fields import field_locator
from pyremu.proto_diff.protocols import ble
from pyremu.proto_diff.protocols.ble.consts import HCI_TUNNEL_ETHERTYPE
from pyremu.proto_diff.protocols.ble.controller import (
    command_complete,
    EVT_COMMAND_COMPLETE,
)
from pyremu.proto_diff.protocols.ble.tunnel import build_frame
from pyremu.proto_diff.protocols.schema import LayerEncoder
from pyremu.proto_diff.protocols.schema.runtime import parse_named_layer


def test_hci_command_schema_codec_roundtrip() -> None:
    frame = ble.command(0x0C03, b"\x00\x01")
    assert frame == b"\x01\x03\x0c\x02\x00\x01"
    values, status = parse_named_layer("hci", frame, 0, len(frame))
    assert status == "ok"
    assert values is not None
    assert values["packet_type"] == 1
    assert values["opcode"] == 0x0C03
    assert values["parameter_length"] == 2
    expected = LayerEncoder("hci").encode(
        {"packet_type": 1, "opcode": 0x0C03},
        b"\x00\x01",
    )
    assert frame == expected


def test_hci_acl_and_event_schema_codec_roundtrip() -> None:
    acl = ble.acl_packet(0x40, b"abc")
    assert acl == b"\x02\x40\x20\x03\x00abc"
    values, status = parse_named_layer("hci", acl, 0, len(acl))
    assert status == "ok"
    assert values is not None
    assert values["packet_type"] == 2
    assert values["handle"] == 0x40
    assert values["data_length"] == 3
    assert values["payload_offset"] == 5
    assert values["payload_length"] == 3
    expected_acl = LayerEncoder("hci").encode(
        {"packet_type": 2, "handle": 0x40, "pb": 2, "bc": 0},
        b"abc",
    )
    assert acl == expected_acl

    event = command_complete(0x0C03, b"")
    assert event[0] == 4
    assert event[1] == EVT_COMMAND_COMPLETE
    assert event[2] == 3
    values, status = parse_named_layer("hci", event, 0, len(event))
    assert status == "ok"
    assert values is not None
    assert values["event_code"] == EVT_COMMAND_COMPLETE
    assert values["event_length"] == 3


def test_hci_field_locator_uses_schema_and_tunnel() -> None:
    frame = ble.acl_packet(0x40, b"abc")
    assert field_locator("hci.packet_type")(frame) == (0, 1)
    assert field_locator("hci.handle")(frame) == (1, 2)
    assert field_locator("hci.length")(frame) == (3, 2)
    assert field_locator("hci.payload")(frame) == (5, 3)
    command = ble.command(0x0C03)
    assert field_locator("hci.packet_type")(command) == (0, 1)
    assert field_locator("hci.handle")(command) is None
    assert field_locator("hci.payload")(command) is None

    dst = bytes.fromhex("020000000002")
    src = bytes.fromhex("020000000001")
    tunneled = build_frame(frame, dst, src)
    assert tunneled[12:14] == HCI_TUNNEL_ETHERTYPE.to_bytes(2, "big")
    assert field_locator("hci.packet_type")(tunneled) == (14, 1)
    assert field_locator("hci.payload")(tunneled) == (19, 3)
