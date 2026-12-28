"""以太网链路层报文头解析的用例."""

from __future__ import annotations

from pyremu.proto_diff.protocols import eth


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
