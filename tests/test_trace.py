# SPDX-LICENSE-IDENTIFIER: MIT
"""基本块物理内存执行轨迹与离线覆盖率分析用例."""

from __future__ import annotations

from pathlib import Path

import pytest

from pyremu.basic_types import AddrRange, AddrRangeSet
from pyremu.emulator import Emulator
from pyremu.trace import (
    BlockRecorder,
    BlockTraceAccumulator,
    BlockTraceArchive,
    BlockTraceData,
    BlockTracer,
    BlockTraceRecord,
    CoverageReport,
    TraceFormatError,
)
from tests.instr_encode import b_type, j_type


def test_archive_roundtrip_and_directory_export(tmp_path: Path) -> None:
    records = (
        BlockTraceRecord(0x8000_1000, 8, 0),
        BlockTraceRecord(0x8000_1010, 4, 1),
    )
    data = BlockTraceData(
        records=records,
        dropped=2,
        address_range=AddrRange(0x8000_1000, 0x1000),
    )
    output_dir = tmp_path / "output"
    path = BlockTraceArchive(output_dir).save(data)
    assert path == (output_dir / "block-trace.trace").resolve()
    loaded = BlockTraceArchive(path).load()
    assert loaded.records == data.records and loaded.dropped == data.dropped
    assert loaded.address_range.base_addr == data.address_range.base_addr
    assert loaded.address_range.size == data.address_range.size
    archive = BlockTraceArchive(path)
    decoded = archive.decode(archive.encode(data))
    assert decoded.records == data.records
    assert decoded.address_range.size == data.address_range.size
    with pytest.raises(TraceFormatError):
        archive.decode(b"bad")


def test_coverage_deduplicates_blocks_and_hart_events() -> None:
    data = BlockTraceData(
        records=(
            BlockTraceRecord(0x1000, 8, 0),
            BlockTraceRecord(0x1000, 8, 1),
            BlockTraceRecord(0x2000, 4, 0),
        )
    )
    report = CoverageReport.from_trace(
        data,
        known_blocks=(0x1000, 0x2000, 0x3000),
    )
    assert report.event_count == 3
    assert report.block_count == 2
    assert report.covered_bytes == 12
    assert report.hart_event_counts == ((0, 2), (1, 1))
    assert report.expected_block_count == 3
    assert report.covered_expected_count == 2
    assert report.coverage_ratio == pytest.approx(2 / 3)
    assert report.block_tokens == frozenset(
        {"block:0x0000000000001000", "block:0x0000000000002000"}
    )
    assert report.transitions == ((0x1000, 0x2000),)
    assert report.transition_tokens == frozenset(
        {"edge:0x0000000000001000->0x0000000000002000"}
    )
    assert report.update.blocks == frozenset({0x1000, 0x2000})
    assert report.update.transitions == frozenset({(0x1000, 0x2000)})
    summary = report.to_summary_json()
    assert "blocks" not in summary
    assert summary["block_count"] == 2
    assert summary["transition_count"] == 1


def test_coverage_report_filter_ranges_drops_crossing_transitions() -> None:
    data = BlockTraceData(
        records=(
            BlockTraceRecord(0x1000, 4, 0),
            BlockTraceRecord(0x2000, 4, 0),
            BlockTraceRecord(0x3000, 4, 0),
            BlockTraceRecord(0x4000, 4, 0),
        )
    )
    ranges = AddrRangeSet(
        [AddrRange(0x1000, 0x1000), AddrRange(0x3000, 0x1000)]
    )
    full = CoverageReport.from_trace(data)
    assert full.update.transitions == frozenset(
        {
            (0x1000, 0x2000),
            (0x2000, 0x3000),
            (0x3000, 0x4000),
        }
    )
    filtered = full.filter_ranges(ranges)
    assert filtered.block_addresses == frozenset({0x1000, 0x3000})
    assert filtered.transitions == ()
    scoped = CoverageReport.from_trace_ranges(data, ranges)
    assert scoped.block_addresses == frozenset({0x1000, 0x3000})
    assert scoped.transitions == ()
    assert scoped.event_count == 2


def test_block_tracer_records_physical_basic_blocks() -> None:
    emu = Emulator(
        harts_num=1,
        prog_cnt=0x1000,
        ram_base=0,
        ram_size=0x10000,
    )
    nop = (0x0000_0013).to_bytes(4, "little")
    code = (
        nop
        + b_type(0x63, 0, 0, 0, 8).to_bytes(4, "little")
        + nop
        + j_type(0x6F, 0, 8).to_bytes(4, "little")
        + nop
        + nop
    )
    emu.load_code(0x1000, code)
    emu._bp_addrs = [0x1014]
    tracer = BlockTracer(16, AddrRange(0x1000, 0x1000))
    tracer.attach(emu)
    emu.run(timeout=0)
    records = tracer.data().records
    assert [(record.pc, record.length) for record in records] == [
        (0x1000, 8),
        (0x100C, 4),
    ]
    assert all(record.hart_id == 0 for record in records)
    emu.close()


def test_block_tracer_range_filters_records() -> None:
    emu = Emulator(
        harts_num=1,
        prog_cnt=0x1000,
        ram_base=0,
        ram_size=0x10000,
    )
    nop = (0x0000_0013).to_bytes(4, "little")
    emu.load_code(0x1000, nop * 3)
    emu._bp_addrs = [0x100C]
    tracer = BlockTracer(8, AddrRange(0x2000, 0x1000))
    tracer.attach(emu)
    emu.run(timeout=0)
    assert tracer.count == 0
    emu.close()


def test_block_tracer_merge_into_accumulator() -> None:
    tracer = BlockTracer(4)
    jal_zero = 0x0000_006F
    tracer.record_fetch(0, 0x1000, jal_zero)
    tracer.record_fetch(0, 0x1000, jal_zero)
    accumulator = BlockTraceAccumulator()
    tracer.merge_into(accumulator)
    assert accumulator.block_count == 1
    record = accumulator.data().records[0]
    assert (record.pc, record.length) == (0x1000, 4)
    tracer.reset()
    assert tracer.count == 0


def test_trace_accumulator_merges_slices_and_dropped_counts() -> None:
    accumulator = BlockTraceAccumulator()
    accumulator.add_data(
        BlockTraceData(
            records=(
                BlockTraceRecord(0x1000, 4, 0),
                BlockTraceRecord(0x2000, 8, 0),
            ),
            dropped=1,
        )
    )
    accumulator.add_data(
        BlockTraceData(
            records=(
                BlockTraceRecord(0x1000, 8, 1),
                BlockTraceRecord(0x3000, 2, 0),
            ),
            dropped=2,
        )
    )
    assert accumulator.block_count == 3
    assert accumulator.dropped == 3
    data = accumulator.data()
    assert [(record.pc, record.length) for record in data.records] == [
        (0x1000, 8),
        (0x2000, 8),
        (0x3000, 2),
    ]
    assert data.dropped == 3


def test_block_recorder_classifies_32bit_block_ends() -> None:
    # jal, jalr, beq, ecall, mret 终结基本块; addi, csrrw 不终结.
    for instr in (
        0x0000_006F,
        0x0000_8067,
        0x0000_0063,
        0x0000_0073,
        0x3020_0073,
    ):
        assert BlockRecorder.is_block_end_32(instr)
    for instr in (0x0000_0013, 0x3000_1073):
        assert not BlockRecorder.is_block_end_32(instr)


def test_block_recorder_classifies_compressed_block_ends() -> None:
    # C.J, C.BEQZ, C.BNEZ, C.JR 终结基本块; C.NOP, C.MV 不终结.
    for half in (0xA001, 0xC001, 0xE001, 0x8082):
        assert BlockRecorder.is_block_end_16(half)
    for half in (0x0001, 0x800E):
        assert not BlockRecorder.is_block_end_16(half)
