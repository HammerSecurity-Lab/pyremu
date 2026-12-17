"""分片重组、序号过滤与重传队列的用例."""

from __future__ import annotations

import pytest

from pyremu.proto_diff.reasm_pack import (
    FragmentReassembler,
    RetransmitQueue,
    SequenceFilter,
    unwrap_sequence,
)
from pyremu.utils.math.algo import compare_payloads


def test_fragment_reassembles_out_of_order_and_duplicates() -> None:
    reassembler = FragmentReassembler()
    assert reassembler.add(4, b"ef") is True
    assert reassembler.add(0, b"abcd") is True
    assert reassembler.add(0, b"abcd") is False
    assert reassembler.assemble() == b"abcdef"
    assert reassembler.missing_ranges(8) == [(6, 8)]


def test_fragment_rejects_conflicting_overlap_by_default() -> None:
    reassembler = FragmentReassembler()
    reassembler.add(0, b"abcd")
    with pytest.raises(ValueError, match="不一致"):
        reassembler.add(2, b"XY")


def test_fragment_overlap_policies() -> None:
    ignore = FragmentReassembler(overlap="ignore")
    ignore.add(0, b"abcd")
    ignore.add(2, b"XY")
    assert ignore.assemble() == b"abcd"

    overwrite = FragmentReassembler(overlap="overwrite")
    overwrite.add(0, b"abcd")
    overwrite.add(2, b"XY")
    assert overwrite.assemble() == b"abXY"


def test_fragment_prefix_and_completeness() -> None:
    reassembler = FragmentReassembler(max_size=8)
    reassembler.add(2, b"cd")
    assert reassembler.assemble_prefix() == (b"", 0)
    reassembler.add(0, b"ab")
    assert reassembler.assemble(4) == b"abcd"
    assert reassembler.assemble(6) is None
    with pytest.raises(ValueError, match="最大长度"):
        reassembler.add(7, b"xx")


def test_sequence_filter_filters_duplicates_and_old_entries() -> None:
    filter_ = SequenceFilter(window=4)
    assert filter_.accept(10) is True
    assert filter_.accept(12) is True
    assert filter_.accept(10) is False
    assert filter_.accept(11) is True
    assert filter_.accept(5) is False
    assert filter_.accept(15) is True


def test_unwrap_sequence_handles_wrap() -> None:
    assert unwrap_sequence(0x0000_0002, 0xFFFF_FFFE) == 0x1_0000_0002
    assert unwrap_sequence(0xFFFF_FFFE, 0x0000_0002) == -2


def test_retransmit_queue_tracks_deadlines_and_retries() -> None:
    queue = RetransmitQueue(timeout_ms=10, max_retries=2)
    queue.add("a", 0, b"xy", now_ms=0)
    assert queue.next_deadline_ms() == 10
    assert queue.due(9) == []
    first = queue.due(10)
    assert [item.attempt for item in first] == [1]
    assert queue.next_deadline_ms() == 20
    assert [item.attempt for item in queue.due(20)] == [2]
    assert queue.due(30) == []
    assert queue.is_empty


def test_retransmit_queue_ack_prefix() -> None:
    queue = RetransmitQueue(timeout_ms=5)
    queue.add("a", 0, b"ab", now_ms=0)
    queue.add("b", 2, b"cd", now_ms=0)
    assert queue.ack_prefix(2) == ["a"]
    assert queue.ack("b") is True
    assert queue.is_empty


def test_compare_payloads_reports_index_values() -> None:
    entries = compare_payloads(b"abcd", b"aXcd")
    assert [(item.index, item.old, item.new) for item in entries] == [
        (1, ord("b"), ord("X"))
    ]
