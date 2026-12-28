"""HCI 链路层帧解析的用例."""

from __future__ import annotations

from pyremu.proto_diff.protocols import ble


def test_hci_command_is_link_layer_frame() -> None:
    frame = ble.command(0x0C03)

    meta = ble.default_frame_parser().parse(frame)

    assert meta["status"] == "ok"
    assert meta["hci"]["packet_type"] == 1


def test_hci_acl_carries_l2cap_payload() -> None:
    frame = ble.acl_packet(0x40, b"\x03\x00\x04\x00abc")

    meta = ble.default_frame_parser().parse(frame)

    assert meta["status"] == "ok"
    assert meta["hci"]["handle"] == 0x40
    assert meta["l2cap"]["cid"] == 4
    assert meta["l2cap"]["payload_length"] == 3
