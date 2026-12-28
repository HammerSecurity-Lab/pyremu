"""以太网帧头按协议定义编解码与字段定位的用例."""

from __future__ import annotations

from pyremu.proto_diff.fuzz.fields import field_locator
from pyremu.proto_diff.protocols.eth.frames import (
    DEFAULT_DST_MAC,
    DEFAULT_SRC_MAC,
    eth_header,
)
from pyremu.proto_diff.protocols.schema import LayerEncoder
from pyremu.proto_diff.protocols.schema.runtime import parse_named_layer


def test_ethernet_schema_codec_roundtrip() -> None:
    header = LayerEncoder("ethernet").encode(
        {
            "dst_mac": DEFAULT_DST_MAC,
            "src_mac": DEFAULT_SRC_MAC,
            "ethertype": 0x0806,
        }
    )
    assert header == DEFAULT_DST_MAC + DEFAULT_SRC_MAC + b"\x08\x06"
    values, status = parse_named_layer("ethernet", header, 0, len(header))
    assert status == "ok"
    assert values is not None
    assert values["dst_mac"] == "02:00:00:00:00:02"
    assert values["src_mac"] == "02:00:00:00:00:01"
    assert values["ethertype"] == 0x0806


def test_eth_header_builder_uses_schema_encoder() -> None:
    header = eth_header(DEFAULT_DST_MAC, DEFAULT_SRC_MAC, 0x0800)
    expected = LayerEncoder("ethernet").encode(
        {
            "dst_mac": DEFAULT_DST_MAC,
            "src_mac": DEFAULT_SRC_MAC,
            "ethertype": 0x0800,
        }
    )
    assert header == expected
    assert field_locator("eth.dst")(header) == (0, 6)
    assert field_locator("eth.src")(header) == (6, 6)
    assert field_locator("eth.ethertype")(header) == (12, 2)
