"""HCI-over-Ethernet 隧道按协议定义编解码与负载提取的用例."""

from __future__ import annotations

from pyremu.proto_diff.protocols import ble
from pyremu.proto_diff.protocols.ble.tunnel import (
    build_frame,
    tunnel_payload,
)
from pyremu.proto_diff.protocols.schema import LayerEncoder

_DST = bytes.fromhex("020000000002")
_SRC = bytes.fromhex("020000000001")


def test_tunnel_schema_codec_and_payload() -> None:
    hci = ble.command(0x0C03)
    frame = build_frame(hci, dst_mac=_DST, src_mac=_SRC)
    expected = LayerEncoder("ble_tunnel").encode(
        {
            "dst_mac": _DST,
            "src_mac": _SRC,
            "ethertype": ble.HCI_TUNNEL_ETHERTYPE,
        },
        hci,
    )
    assert frame == expected
    assert tunnel_payload(frame) == hci
    assert tunnel_payload(frame[:13]) is None
    non_tunnel = _DST + _SRC + b"\x08\x00" + hci
    assert tunnel_payload(non_tunnel) is None
    empty = build_frame(b"", dst_mac=_DST, src_mac=_SRC)
    assert tunnel_payload(empty) == b""


def test_tunnel_parser_exposes_schema_payload_span() -> None:
    hci = ble.command(0x0C03)
    frame = build_frame(hci, dst_mac=_DST, src_mac=_SRC)
    meta = ble.default_tunnel_parser().parse(frame)
    assert meta["status"] == "ok"
    assert meta["link"]["payload_offset"] == 14
    assert meta["link"]["payload_length"] == len(hci)
