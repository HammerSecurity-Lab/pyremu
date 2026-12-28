"""ARP 按协议定义编解码与字段定位的用例."""

from __future__ import annotations

from pyremu.proto_diff.fuzz.fields import field_locator
from pyremu.proto_diff.protocols.arp.frames import arp_frame
from pyremu.proto_diff.protocols.arp.phase import arp_mutations, arp_phase
from pyremu.proto_diff.protocols.eth import default_frame_parser
from pyremu.proto_diff.protocols.eth.frames import (
    DEFAULT_DST_MAC,
    DEFAULT_SRC_MAC,
    eth_header,
)
from pyremu.proto_diff.protocols.schema import LayerEncoder
from pyremu.proto_diff.protocols.schema.runtime import parse_named_layer

_SHA = bytes.fromhex("020000000001")
_THA = bytes(6)


def test_arp_schema_codec_roundtrip_with_defaults() -> None:
    arp = LayerEncoder("arp").encode(
        {
            "oper": 1,
            "sender_mac": _SHA,
            "sender_ip": "10.0.0.1",
            "target_mac": _THA,
            "target_ip": "10.0.0.2",
        }
    )
    assert arp[:8] == bytes.fromhex("0001080006040001")
    values, status = parse_named_layer("arp", arp, 0, len(arp))
    assert status == "ok"
    assert values is not None
    assert values["oper"] == 1
    assert values["is_request"] is True
    assert values["sender_ip"] == "10.0.0.1"
    assert values["target_ip"] == "10.0.0.2"
    assert "htype" not in values


def test_arp_frame_builder_uses_schema_encoder() -> None:
    frame = arp_frame(1, _SHA, "10.0.0.1", _THA, "10.0.0.2")
    expected = eth_header(
        DEFAULT_DST_MAC, DEFAULT_SRC_MAC, 0x0806
    ) + LayerEncoder("arp").encode(
        {
            "oper": 1,
            "sender_mac": _SHA,
            "sender_ip": "10.0.0.1",
            "target_mac": _THA,
            "target_ip": "10.0.0.2",
        }
    )
    assert frame == expected
    meta = default_frame_parser().parse(frame)
    assert meta["status"] == "ok"
    assert meta["arp"]["is_request"] is True
    assert arp_phase(frame) == "start"
    assert arp_phase(arp_frame(2, _SHA, "10.0.0.1", _THA, "10.0.0.2")) is None


def test_arp_field_locator_derives_spans_from_schema() -> None:
    frame = arp_frame(1, _SHA, "10.0.0.1", _THA, "10.0.0.2")
    assert field_locator("arp.oper")(frame) == (20, 2)
    assert field_locator("arp.sender_mac")(frame) == (22, 6)
    assert field_locator("arp.sender_ip")(frame) == (28, 4)
    assert field_locator("arp.target_mac")(frame) == (32, 6)
    assert field_locator("arp.target_ip")(frame) == (38, 4)


def test_arp_phase_mutations_use_schema_spans() -> None:
    frame = arp_frame(1, _SHA, "10.0.0.1", _THA, "10.0.0.2")
    mutations = dict(arp_mutations(frame, "start"))
    assert "arp.oper=2" in mutations
    assert "arp.hlen=0" in mutations
    assert "arp.plen=0" in mutations
    meta = default_frame_parser().parse(mutations["arp.oper=2"])
    assert meta["arp"]["is_reply"] is True
