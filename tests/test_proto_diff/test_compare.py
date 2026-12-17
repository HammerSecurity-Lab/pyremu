"""差分比较的用例."""

from __future__ import annotations

from pathlib import Path

from pyremu.proto_diff.compare import (
    compare,
    DiffReport,
    StrictComparator,
)
from pyremu.proto_diff.event_log import EventLog, EventLogWriter, read_log
from pyremu.proto_diff.protocols.eth import (
    default_comparators,
    default_normalizers,
)
from pyremu.proto_diff.trace import normalize
from tests.test_proto_diff.helpers import (
    empty_schedule,
    make_link,
    udp_frame,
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
    link = make_link(empty_schedule(), capture=capture)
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


def test_report_serializes() -> None:
    report = DiffReport(mismatches=())
    assert report.as_dict() == {"result": "match", "mismatches": []}
