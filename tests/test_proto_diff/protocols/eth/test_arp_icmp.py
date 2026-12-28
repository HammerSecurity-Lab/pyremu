"""ARP 与 ICMP 的归一化与差分比较."""

from __future__ import annotations

from pathlib import Path

from pyremu.proto_diff.differential.compare import compare
from pyremu.proto_diff.differential.trace import normalize
from pyremu.proto_diff.event_log import EventLogWriter, read_log
from pyremu.proto_diff.link import FrameSchedule
from pyremu.proto_diff.protocols.arp.frames import arp_frame
from pyremu.proto_diff.protocols.eth import (
    default_comparators,
    default_normalizers,
)
from pyremu.proto_diff.protocols.icmp.frames import (
    icmp_frame,
    icmpv6_echo_frame,
    icmpv6_neighbor_frame,
)
from tests.test_proto_diff.helpers import make_link


def _write(
    path: Path,
    frames: tuple[bytes, ...],
    *,
    capture: str = "meta",
) -> None:
    link = make_link(FrameSchedule(events={}), capture=capture)
    writer = EventLogWriter(
        path,
        run_id=path.stem,
        variant=path.stem,
        capture=capture,
    )
    for now, frame in enumerate(frames):
        for record in link.receive("a", frame, now):
            writer.write(record)
    writer.close()


def _compare(first: Path, second: Path):
    return compare(
        normalize(read_log(first), default_normalizers()),
        normalize(read_log(second), default_normalizers()),
        default_comparators(),
    )


def test_arp_and_icmp_are_normalized(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl.gz"
    _write(
        path,
        (
            arp_frame(
                1,
                bytes.fromhex("020000000001"),
                "10.0.0.1",
                bytes(6),
                "10.0.0.2",
            ),
            icmp_frame(8, 0, 0x1234, 7, b"ping"),
        ),
    )

    trace = normalize(read_log(path), default_normalizers())

    assert [event.protocol for event in trace.directions["a->b"]] == [
        "arp",
        "ipv4",
        "icmp",
    ]


def test_arp_and_icmp_match_identical_runs(tmp_path: Path) -> None:
    frames = (
        arp_frame(
            1,
            bytes.fromhex("020000000001"),
            "10.0.0.1",
            bytes(6),
            "10.0.0.2",
        ),
        icmp_frame(8, 0, 0x1234, 7, b"ping"),
    )
    first = tmp_path / "first.jsonl.gz"
    second = tmp_path / "second.jsonl.gz"
    _write(first, frames)
    _write(second, frames)
    assert _compare(first, second).is_match


def test_icmp_sequence_difference_is_detected(tmp_path: Path) -> None:
    first = tmp_path / "first.jsonl.gz"
    second = tmp_path / "second.jsonl.gz"
    _write(first, (icmp_frame(8, 0, 0x1234, 7, b"ping"),))
    _write(second, (icmp_frame(8, 0, 0x1234, 8, b"ping"),))
    report = _compare(first, second)
    assert not report.is_match
    assert "icmp.sequence" in {item.rule for item in report.mismatches}


def test_icmp_payload_difference_is_detected_when_captured(
    tmp_path: Path,
) -> None:
    first = tmp_path / "first.jsonl.gz"
    second = tmp_path / "second.jsonl.gz"
    _write(first, (icmp_frame(8, 0, 0x1234, 7, b"ping"),), capture="full")
    _write(second, (icmp_frame(8, 0, 0x1234, 7, b"pong"),), capture="full")
    report = _compare(first, second)
    assert not report.is_match
    assert "icmp.sequence" in {item.rule for item in report.mismatches}


def test_icmpv6_neighbor_options_length_is_compared(tmp_path: Path) -> None:
    target = bytes.fromhex("fe800000000000000000000000000002")
    first = tmp_path / "first.jsonl.gz"
    second = tmp_path / "second.jsonl.gz"
    _write(first, (icmpv6_neighbor_frame(136, target),))
    _write(
        second,
        (
            icmpv6_neighbor_frame(
                136,
                target,
                options=b"\x01\x01" + bytes(6),
            ),
        ),
    )

    trace = normalize(read_log(first), default_normalizers())
    events = trace.directions["a->b"]
    assert [event.protocol for event in events] == ["ipv6", "icmpv6"]
    assert events[1].field("options_length") == 0
    assert events[1].field("option_types") == ""
    second_trace = normalize(read_log(second), default_normalizers())
    assert second_trace.directions["a->b"][1].field("option_types") == "1:8"

    report = _compare(first, second)
    assert not report.is_match
    assert "icmpv6.sequence" in {item.rule for item in report.mismatches}


def test_icmpv6_is_normalized_and_compared(tmp_path: Path) -> None:
    """ICMPv6 事件进入默认归一化与比较链路."""
    first = tmp_path / "first.jsonl.gz"
    second = tmp_path / "second.jsonl.gz"
    _write(first, (icmpv6_echo_frame(128, 0, 1, 7, b"ping"),))
    _write(second, (icmpv6_echo_frame(128, 0, 1, 8, b"ping"),))

    trace = normalize(read_log(first), default_normalizers())
    assert [event.protocol for event in trace.directions["a->b"]] == [
        "ipv6",
        "icmpv6",
    ]
    report = _compare(first, second)
    assert not report.is_match
    assert "icmpv6.sequence" in {item.rule for item in report.mismatches}
