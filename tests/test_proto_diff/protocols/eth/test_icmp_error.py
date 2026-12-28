"""ICMP 错误应答报文头解析与语义关联的用例."""

from __future__ import annotations

from pyremu.proto_diff.event_log import FrameRecord
from pyremu.proto_diff.protocols.eth import default_frame_parser
from pyremu.proto_diff.protocols.eth.frames import (
    DEFAULT_IPV6_DST,
    DEFAULT_IPV6_SRC,
    eth_ipv4,
    ipv6_frame,
)
from pyremu.proto_diff.protocols.icmp.frames import (
    icmp_frame,
    icmpv6_echo_frame,
)
from pyremu.proto_diff.protocols.icmp.semantics import (
    IcmpSemanticModel,
    Icmpv6SemanticModel,
)
from pyremu.proto_diff.protocols.schema import LayerEncoder
from pyremu.proto_diff.semantics import FeedbackKind


def _record(
    direction: str,
    frame: int,
    meta: dict,
) -> FrameRecord:
    return FrameRecord(
        direction=direction,
        frame=frame,
        action="pass",
        output=meta,
    )


def _icmpv4_error_frame(quoted: bytes) -> bytes:
    body = LayerEncoder("icmpv4").encode(
        {"type": 3, "code": 1, "rest": 0},
        quoted,
    )
    return eth_ipv4(1, body)


def _icmpv6_error_frame(quoted: bytes) -> bytes:
    length = 8 + len(quoted)
    pseudo = (
        DEFAULT_IPV6_SRC
        + DEFAULT_IPV6_DST
        + length.to_bytes(4, "big")
        + b"\x00\x00\x00\x3a"
    )
    body = LayerEncoder("icmpv6").encode(
        {"type": 1, "code": 4},
        quoted,
        pseudo,
    )
    return ipv6_frame(58, body)


def test_icmpv4_error_quoted_request_is_parsed() -> None:
    request = icmp_frame(8, 0, 0x1234, 7, b"ab")
    quoted = request[14 : 14 + 20 + 8]
    error = _icmpv4_error_frame(quoted)
    meta = default_frame_parser().parse(error)
    assert meta["status"] == "ok"
    icmp = meta["transport"]["icmp"]
    assert icmp["type"] == 3
    assert icmp["quoted"] == {
        "type": 8,
        "code": 0,
        "ident": 0x1234,
        "seq": 7,
    }


def test_icmpv4_error_matches_pending_echo_request() -> None:
    model = IcmpSemanticModel()
    parser = default_frame_parser()
    request = icmp_frame(8, 0, 0x1234, 7, b"ab")
    assert model.observe(_record("a->b", 1, parser.parse(request))) == ()
    error = _icmpv4_error_frame(request[14 : 14 + 20 + 8])
    feedback = model.observe(_record("b->a", 2, parser.parse(error)))
    assert len(feedback) == 1
    assert feedback[0].kind == FeedbackKind.VALID_RESPONSE
    assert feedback[0].rule == "icmp.error"
    assert feedback[0].request_frame == 1
    assert feedback[0].response_frame == 2
    assert feedback[0].fields == (
        ("code", 1),
        ("ident", 0x1234),
        ("seq", 7),
        ("type", 3),
    )


def test_icmpv6_error_quoted_request_is_parsed_and_matched() -> None:
    model = Icmpv6SemanticModel()
    parser = default_frame_parser()
    request = icmpv6_echo_frame(128, 0, 0x1234, 7, b"ab")
    meta = parser.parse(request)
    assert meta["status"] == "ok"
    assert model.observe(_record("a->b", 1, meta)) == ()
    quoted = request[14 : 14 + 40 + 8]
    error = _icmpv6_error_frame(quoted)
    error_meta = parser.parse(error)
    assert error_meta["status"] == "ok"
    assert error_meta["transport"]["icmpv6"]["quoted"] == {
        "type": 128,
        "code": 0,
        "ident": 0x1234,
        "seq": 7,
    }
    feedback = model.observe(_record("b->a", 2, error_meta))
    assert len(feedback) == 1
    assert feedback[0].kind == FeedbackKind.VALID_RESPONSE
    assert feedback[0].rule == "icmpv6.error"
    assert feedback[0].request_frame == 1
    assert feedback[0].response_frame == 2
