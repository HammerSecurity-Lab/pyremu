"""IEEE 802.15.4 MAC 字段与归一化比较的用例."""

from __future__ import annotations

from pyremu.proto_diff.event_log import FrameRecord
from pyremu.proto_diff.protocols import ieee802154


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
