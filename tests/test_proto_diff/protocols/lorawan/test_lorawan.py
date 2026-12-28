"""LoRaWAN PHYPayload 字段解析的用例."""

from __future__ import annotations

from pyremu.proto_diff.protocols import lorawan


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
