"""RFID ISO 15693 帧公共前缀解析的用例."""

from __future__ import annotations

from pyremu.proto_diff.protocols import rfid


def test_rfid_command_fields() -> None:
    meta = rfid.default_frame_parser().parse(b"\x26\x01\x00\x00")

    assert meta["status"] == "ok"
    assert meta["rfid"] == {
        "flags": 0x26,
        "command": 1,
        "data_length": 2,
    }
