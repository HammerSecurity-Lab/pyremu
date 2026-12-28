"""差分比较的用例."""

from __future__ import annotations

from pathlib import Path

from pyremu.proto_diff.differential.compare import (
    compare,
    DiffReport,
    StrictComparator,
)
from pyremu.proto_diff.differential.trace import normalize
from pyremu.proto_diff.event_log import EventLog, EventLogWriter, read_log
from pyremu.proto_diff.link import FrameSchedule
from pyremu.proto_diff.protocols.eth import (
    default_comparators,
    default_normalizers,
)
from pyremu.proto_diff.protocols.udp.frames import udp6_frame, udp_frame
from pyremu.proto_diff.types import (
    ProtocolTrace,
    TraceEvent,
)
from tests.test_proto_diff.helpers import (
    make_link,
    VariantSpec,
    write_variant,
)


def _compare(
    first: Path,
    second: Path,
    *,
    profile: str = "semantic",
) -> DiffReport:
    expected = normalize(
        read_log(first),
        default_normalizers(),
    )
    actual = normalize(
        read_log(second),
        default_normalizers(),
    )
    if profile == "strict":
        comparators = {
            "tcp": StrictComparator("tcp"),
            "udp": StrictComparator("udp"),
        }
    else:
        comparators = default_comparators()
    return compare(expected, actual, comparators)


def test_semantic_matches_segmentation_and_isn(tmp_path: Path) -> None:
    first = tmp_path / "first.jsonl.gz"
    second = tmp_path / "second.jsonl.gz"
    write_variant(VariantSpec(first, "first", 1000, 2000, (10,)))
    write_variant(VariantSpec(second, "second", 9000, 7000, (4, 6)))
    assert _compare(first, second).is_match


def test_strict_detects_segmentation(tmp_path: Path) -> None:
    first = tmp_path / "first.jsonl.gz"
    second = tmp_path / "second.jsonl.gz"
    write_variant(VariantSpec(first, "first", 1000, 2000, (10,)))
    write_variant(VariantSpec(second, "second", 1000, 2000, (4, 6)))
    assert not _compare(first, second, profile="strict").is_match


def test_semantic_ignores_window(tmp_path: Path) -> None:
    first = tmp_path / "first.jsonl.gz"
    second = tmp_path / "second.jsonl.gz"
    write_variant(VariantSpec(first, "first", 1000, 2000, (10,), window=1024))
    write_variant(
        VariantSpec(second, "second", 1000, 2000, (10,), window=65535)
    )
    assert _compare(first, second).is_match


def test_semantic_detects_payload_bytes(tmp_path: Path) -> None:
    first = tmp_path / "first.jsonl.gz"
    second = tmp_path / "second.jsonl.gz"
    write_variant(
        VariantSpec(first, "first", 1000, 2000, (10,), capture="full")
    )
    write_variant(
        VariantSpec(
            second,
            "second",
            1000,
            2000,
            (10,),
            fill=b"y",
            capture="full",
        )
    )
    report = _compare(first, second)
    assert not report.is_match
    assert "tcp.payload" in {item.rule for item in report.mismatches}


def test_semantic_matches_payload_across_segmentation(tmp_path: Path) -> None:
    first = tmp_path / "first.jsonl.gz"
    second = tmp_path / "second.jsonl.gz"
    write_variant(
        VariantSpec(first, "first", 1000, 2000, (10,), capture="full")
    )
    write_variant(
        VariantSpec(
            second,
            "second",
            9000,
            7000,
            (4, 6),
            capture="full",
        )
    )
    assert _compare(first, second).is_match


def test_semantic_detects_missing_data(tmp_path: Path) -> None:
    first = tmp_path / "first.jsonl.gz"
    second = tmp_path / "second.jsonl.gz"
    write_variant(VariantSpec(first, "first", 1000, 2000, (10,)))
    write_variant(VariantSpec(second, "second", 1000, 2000, (4,)))
    report = _compare(first, second)
    assert not report.is_match
    assert "tcp.data" in {item.rule for item in report.mismatches}


def _write_udp(
    path: Path,
    frames: tuple[bytes, ...],
    *,
    capture: str = "meta",
) -> EventLog:
    link = make_link(FrameSchedule(events={}), capture=capture)
    writer = EventLogWriter(
        path,
        run_id="udp",
        variant="udp",
        capture=capture,
    )
    for now, frame in enumerate(frames):
        for record in link.receive("a", frame, now):
            writer.write(record)
    writer.close()
    return read_log(path)


def test_udp_comparison(tmp_path: Path) -> None:
    frames = (udp_frame(b"abc"), udp_frame(b"de"))
    first = tmp_path / "first.jsonl.gz"
    second = tmp_path / "second.jsonl.gz"
    _write_udp(first, frames)
    _write_udp(second, frames)
    assert _compare(first, second).is_match


def test_udp_payload_difference_is_detected_when_captured(
    tmp_path: Path,
) -> None:
    first = tmp_path / "first.jsonl.gz"
    second = tmp_path / "second.jsonl.gz"
    _write_udp(first, (udp_frame(b"abc"),), capture="full")
    _write_udp(second, (udp_frame(b"abd"),), capture="full")
    report = _compare(first, second)
    assert not report.is_match


def test_ip_normalization_ignores_volatile_ipv4_fields(tmp_path: Path) -> None:
    frame = udp_frame(b"abc")
    changed = bytearray(frame)
    changed[18:20] = (99).to_bytes(2, "big")
    changed[24:26] = b"\xff\xff"
    first = tmp_path / "first.jsonl.gz"
    second = tmp_path / "second.jsonl.gz"
    _write_udp(first, (frame,))
    _write_udp(second, (bytes(changed),))
    assert _compare(first, second).is_match


def test_ip_normalization_detects_ipv4_ttl_difference(tmp_path: Path) -> None:
    frame = udp_frame(b"abc")
    changed = bytearray(frame)
    changed[22] = 1
    first = tmp_path / "first.jsonl.gz"
    second = tmp_path / "second.jsonl.gz"
    _write_udp(first, (frame,))
    _write_udp(second, (bytes(changed),))
    report = _compare(first, second)
    assert not report.is_match
    assert any(
        item.rule == "event.value" and "ttl" in str(item.expected)
        for item in report.mismatches
    )


def test_ip_normalization_detects_ipv4_dscp_ecn_difference(
    tmp_path: Path,
) -> None:
    frame = udp_frame(b"abc")
    changed = bytearray(frame)
    changed[15] = 0x28
    first = tmp_path / "first.jsonl.gz"
    second = tmp_path / "second.jsonl.gz"
    _write_udp(first, (frame,))
    _write_udp(second, (bytes(changed),))
    report = _compare(first, second)
    assert not report.is_match
    assert any(
        item.rule == "event.value" and "dscp_ecn" in str(item.expected)
        for item in report.mismatches
    )


def test_ip_normalization_detects_ipv4_flags_difference(tmp_path: Path) -> None:
    frame = udp_frame(b"abc")
    changed = bytearray(frame)
    changed[20:22] = b"\x00\x00"
    first = tmp_path / "first.jsonl.gz"
    second = tmp_path / "second.jsonl.gz"
    _write_udp(first, (frame,))
    _write_udp(second, (bytes(changed),))
    report = _compare(first, second)
    assert not report.is_match
    assert any(
        item.rule == "event.value" and "flags" in str(item.expected)
        for item in report.mismatches
    )


def test_ip_normalization_handles_ipv6_headers(tmp_path: Path) -> None:
    frame = udp6_frame(b"abc")
    flow_changed = bytearray(frame)
    flow_changed[15] = 0x05
    flow_changed[16] = 0x12
    flow_changed[17] = 0x34
    first = tmp_path / "first.jsonl.gz"
    second = tmp_path / "second.jsonl.gz"
    _write_udp(first, (frame,))
    _write_udp(second, (bytes(flow_changed),))
    flow_report = _compare(first, second)
    assert not flow_report.is_match
    assert any(
        item.rule == "event.value" and "flow_label" in str(item.expected)
        for item in flow_report.mismatches
    )

    hop_changed = bytearray(frame)
    hop_changed[14 + 7] = 32
    third = tmp_path / "third.jsonl.gz"
    _write_udp(third, (bytes(hop_changed),))
    report = _compare(first, third)
    assert not report.is_match
    assert any(
        item.rule == "event.value" and "hop_limit" in str(item.expected)
        for item in report.mismatches
    )

    header_changed = bytearray(frame)
    header_changed[14 + 6] = 59
    fourth = tmp_path / "fourth.jsonl.gz"
    _write_udp(fourth, (bytes(header_changed),))
    assert not _compare(first, fourth).is_match


def test_protocol_order_diff_detects_cross_protocol_reordering() -> None:
    def make_trace(protocols: tuple[str, ...]) -> ProtocolTrace:
        events = tuple(
            TraceEvent(
                direction="a->b",
                protocol=protocol,
                kind=protocol,
            )
            for protocol in protocols
        )
        return ProtocolTrace(variant="v", directions={"a->b": events})

    same = compare(
        make_trace(("arp", "tcp", "tcp", "icmp")),
        make_trace(("arp", "tcp", "icmp")),
        default_comparators(),
    )
    assert same.is_match

    reordered = compare(
        make_trace(("arp", "tcp", "icmp")),
        make_trace(("tcp", "arp", "icmp")),
        default_comparators(),
    )
    assert not reordered.is_match
    assert [item.rule for item in reordered.mismatches] == ["sequence.protocol"]


def test_tcp_final_ack_uses_last_event_across_wraparound() -> None:
    def trace(ack: int) -> ProtocolTrace:
        events = tuple(
            TraceEvent(
                direction="a->b",
                protocol="tcp",
                kind="tcp",
                fields=(("ack", value),),
            )
            for value in (0xFFFFFFF0, ack)
        )
        return ProtocolTrace(variant="v", directions={"a->b": events})

    report = compare(
        trace(0x10),
        trace(0x20),
        default_comparators(),
    )
    assert not report.is_match
    assert [item.rule for item in report.mismatches] == ["tcp.ack"]


def test_report_serializes() -> None:
    report = DiffReport(mismatches=())
    assert report.as_dict() == {"result": "match", "mismatches": []}
