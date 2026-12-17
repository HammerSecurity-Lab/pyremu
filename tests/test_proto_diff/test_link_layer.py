"""链路层专项测试: Ethernet 与 HCI 帧."""

from __future__ import annotations

from pyremu.proto_diff.protocols import ble, eth


def test_ethernet_unknown_ethertype_keeps_link_header() -> None:
    frame = (
        bytes.fromhex("020000000002")
        + bytes.fromhex("020000000001")
        + b"\x88\xb5"
        + bytes(46)
    )

    meta = eth.default_frame_parser().parse(frame)

    assert meta["status"] == "unknown"
    assert meta["link"] == {
        "dst_mac": "02:00:00:00:00:02",
        "src_mac": "02:00:00:00:00:01",
        "ethertype": 0x88B5,
    }
    assert "ip" not in meta


def test_ethernet_short_frame_is_truncated() -> None:
    meta = eth.default_frame_parser().parse(bytes(10))

    assert meta["status"] == "truncated"
    assert "link" not in meta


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
