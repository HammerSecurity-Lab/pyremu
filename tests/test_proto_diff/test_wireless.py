"""低速无线协议的链路层专项测试."""

from __future__ import annotations

from pyremu.proto_diff.event_log import FrameRecord
from pyremu.proto_diff.protocols import ieee802154, lorawan, rfid


def _record(meta: dict, frame: int = 1) -> FrameRecord:
    return FrameRecord(
        direction="a->b",
        frame=frame,
        action="pass",
        output=meta,
        seq=frame,
    )


def _ieee802154_frame() -> bytes:
    # FCF: 数据帧, PAN ID 压缩, 短地址, 无安全.
    fcf = 0x8841
    return (
        fcf.to_bytes(2, "little")
        + b"\x01"
        + b"\x34\x12"
        + b"\x02\x00"
        + b"\x01\x00"
        + b"zigbee"
    )


def _lorawan_data_frame() -> bytes:
    return (
        b"\x40"
        + b"\x04\x03\x02\x01"
        + b"\x00"
        + b"\x05\x00"
        + b"\x01"
        + b"hi"
        + b"\xaa\xbb\xcc\xdd"
    )


def test_ieee802154_mac_fields() -> None:
    meta = ieee802154.default_frame_parser().parse(_ieee802154_frame())

    assert meta["status"] == "ok"
    assert meta["ieee802154"] == {
        "frame_type": 1,
        "seq": 1,
        "dest_pan": 0x1234,
        "dest_addr": "0200",
        "src_addr": "0100",
        "ack_request": 0,
        "pan_compression": 1,
        "payload_length": 6,
    }


def test_ieee802154_normalizer_and_comparator() -> None:
    meta = ieee802154.default_frame_parser().parse(_ieee802154_frame())
    normalizer = ieee802154.default_normalizers()[0]
    comparator = ieee802154.default_comparators()["ieee802154"]

    first = normalizer.normalize((_record(meta),))
    second = normalizer.normalize((_record(meta),))

    assert first[0].protocol == "ieee802154"
    assert comparator.compare("a->b", first, second) == []


def test_lorawan_data_frame_fields() -> None:
    meta = lorawan.default_frame_parser().parse(_lorawan_data_frame())

    assert meta["status"] == "ok"
    assert meta["lorawan"] == {
        "mtype": 2,
        "major": 0,
        "dev_addr": "04030201",
        "fcnt": 5,
        "fport": 1,
        "payload_length": 2,
        "mic": "aabbccdd",
    }


def test_lorawan_truncated_frame() -> None:
    meta = lorawan.default_frame_parser().parse(b"\x40\x01")

    assert meta["status"] == "truncated"


def test_rfid_command_fields() -> None:
    meta = rfid.default_frame_parser().parse(b"\x26\x01\x00\x00")

    assert meta["status"] == "ok"
    assert meta["rfid"] == {
        "flags": 0x26,
        "command": 1,
        "data_length": 2,
    }
