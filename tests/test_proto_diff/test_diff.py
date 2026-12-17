"""Myers 字节差分的用例."""

from __future__ import annotations

import random

from pyremu.utils.math.algo.myers import (
    content_entries,
    DiffOp,
    myers_diff_comparer,
    myers_entries,
    myers_opcodes,
    unified_diff,
)


def _apply_new(old: bytes, new: bytes, opcodes) -> bytes:
    result = bytearray()
    for op in opcodes:
        if op.tag is DiffOp.keep:
            result.extend(old[op.old_start : op.old_end])
        elif op.tag is DiffOp.insert:
            result.extend(new[op.new_start : op.new_end])
    return bytes(result)


def test_myers_opcodes_reconstruct_sequences() -> None:
    rng = random.Random(7)
    for _ in range(100):
        old = rng.randbytes(rng.randrange(0, 24))
        new = rng.randbytes(rng.randrange(0, 24))
        opcodes = myers_opcodes(old, new)
        assert _apply_new(old, new, opcodes) == new


def test_unified_diff_reports_insertion_offset() -> None:
    hunks = unified_diff(b"abcd", b"abcdXY", context_bytes=1)
    assert len(hunks) == 1
    assert hunks[0].header() == "@@ -3,1 +3,3 @@"
    assert ("+", b"XY") in hunks[0].lines


def test_myers_diff_comparer_keeps_diff_op_enum() -> None:
    result = myers_diff_comparer([1, 2, 3], [1, 3, 4])
    assert [op for op, _item in result] == [
        DiffOp.keep,
        DiffOp.delete,
        DiffOp.keep,
        DiffOp.insert,
    ]
    assert result[0][1] == (1, 0)
    assert result[1][1] == (2, 1)
    assert result[2][1] == (3, 2)
    assert result[3][1] == (4, 2)


def test_myers_accepts_other_sequences() -> None:
    old = (1, 2, 3, 4)
    new = ["x", 2, "y", 4]
    opcodes = myers_opcodes(old, new)
    assert [op.tag for op in opcodes] == [
        DiffOp.delete,
        DiffOp.insert,
        DiffOp.keep,
        DiffOp.delete,
        DiffOp.insert,
        DiffOp.keep,
    ]
    result = myers_diff_comparer("abcd", "axcd")
    assert [op for op, _item in result] == [
        DiffOp.keep,
        DiffOp.delete,
        DiffOp.insert,
        DiffOp.keep,
        DiffOp.keep,
    ]


def test_myers_entries_reports_indices_and_both_values() -> None:
    entries = myers_entries(
        bytes.fromhex("ef9701"), bytes.fromhex("1068fe00fd")
    )
    assert [(item.index, item.old, item.new) for item in entries] == [
        (0, 0xEF, 0x10),
        (1, 0x97, 0x68),
        (2, 0x01, 0xFE),
        (3, None, 0x00),
        (4, None, 0xFD),
    ]


def test_content_entries_compare_same_indices() -> None:
    entries = content_entries(
        bytes.fromhex("ef9701ff02"),
        bytes.fromhex("1068fe00fdff"),
    )
    assert [(item.index, item.old, item.new) for item in entries] == [
        (0, 0xEF, 0x10),
        (1, 0x97, 0x68),
        (2, 0x01, 0xFE),
        (3, 0xFF, 0x00),
        (4, 0x02, 0xFD),
        (5, None, 0xFF),
    ]


def test_content_entries_detects_differences_across_chunk_boundaries() -> None:
    """分块比较须覆盖 64 KiB 边界与两侧长度不等的尾部."""
    boundary = 1 << 16
    old = bytearray(boundary + 8)
    new = bytearray(old)
    new[0] = 1
    new[boundary - 1] = 2
    new[boundary] = 3
    new.append(4)
    entries = content_entries(bytes(old), bytes(new))
    assert [(item.index, item.old, item.new) for item in entries] == [
        (0, 0, 1),
        (boundary - 1, 0, 2),
        (boundary, 0, 3),
        (boundary + 8, None, 4),
    ]
