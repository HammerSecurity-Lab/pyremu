"""运行后离线载荷差异检查的用例."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from bsp.trig_proto.report import (
    analyze_output,
    analyze_round_outcome,
    format_report,
    read_kernel_coverage,
    write_report,
)
from bsp.trig_proto.rounds import round_result_line
from pyremu import configs_gen
from pyremu.trace import (
    BlockTraceArchive,
    BlockTraceData,
    BlockTraceRecord,
)


def test_report_compares_saved_tx_rx_results(tmp_path: Path) -> None:
    out = tmp_path / "case"
    results = out / "results"
    results.mkdir(parents=True)
    (out / "summary.json").write_text(
        json.dumps({"bytes": 4, "is_success": True}), encoding="utf-8"
    )
    (results / "tx.bin").write_bytes(b"\xef\x97\x01\x02")
    (results / "rx.bin").write_bytes(b"\x10\x68\xfe\x00")
    report = analyze_output(out)
    assert report["is_crashed"] is False
    assert report["total_differences"] == 4
    lines = format_report(report)
    assert lines[0] == "test-proto: payload differences count=4"
    assert lines[1] == "test-proto:   ranges=1 stored=1"
    assert "start=0 end=4 count=4" in lines[2]
    assert "tx=0xef rx=0x10" in lines[2]


def test_report_ignores_bytes_beyond_payload_length(tmp_path: Path) -> None:
    """分块快速比较只比较 summary 声明的载荷长度."""
    out = tmp_path / "case"
    results = out / "results"
    results.mkdir(parents=True)
    (out / "summary.json").write_text(
        json.dumps({"bytes": 2, "is_success": True}), encoding="utf-8"
    )
    (results / "tx.bin").write_bytes(b"abZZ")
    (results / "rx.bin").write_bytes(b"abYY")
    report = analyze_output(out)
    assert report["differences"] == []
    assert report["total_differences"] == 0


def test_report_detects_shorter_prefix_result(tmp_path: Path) -> None:
    out = tmp_path / "case"
    results = out / "results"
    results.mkdir(parents=True)
    (out / "summary.json").write_text(
        json.dumps({"bytes": 4, "is_success": False}), encoding="utf-8"
    )
    (results / "tx.bin").write_bytes(b"ab")
    (results / "rx.bin").write_bytes(b"abcd")
    report = analyze_output(out)
    assert report["total_differences"] == 2


def test_report_skips_comparison_on_kernel_crash(tmp_path: Path) -> None:
    out = tmp_path / "case"
    results = out / "results"
    results.mkdir(parents=True)
    (out / "summary.json").write_text(
        json.dumps({"bytes": 2, "is_success": False}), encoding="utf-8"
    )
    (results / "tx.bin").write_bytes(b"ab")
    (results / "rx.bin").write_bytes(b"cd")
    (out / "rx.log").write_text(
        "[    1.000000] Kernel panic - not syncing: test\n",
        encoding="utf-8",
    )
    report = analyze_output(out)
    assert report["is_crashed"] is True
    assert report["differences"] == []
    lines = format_report(report)
    assert "kernel crash detected" in lines[0]


def test_report_writes_all_differences(tmp_path: Path) -> None:
    out = tmp_path / "case"
    results = out / "results"
    results.mkdir(parents=True)
    (out / "summary.json").write_text(
        json.dumps({"bytes": 2, "is_success": True}), encoding="utf-8"
    )
    (results / "tx.bin").write_bytes(b"ab")
    (results / "rx.bin").write_bytes(b"XY")
    report = analyze_output(out)
    path = write_report(report, out)
    assert path is not None
    lines = path.read_text(encoding="utf-8").splitlines()
    assert lines[0] == "test-proto: payload differences count=2"
    assert "ranges=1 stored=1" in lines[1]
    assert "start=0 end=2 count=2" in lines[2]


def test_report_groups_zero_runs_and_content_runs(tmp_path: Path) -> None:
    out = tmp_path / "case"
    results = out / "results"
    results.mkdir(parents=True)
    (out / "summary.json").write_text(
        json.dumps({"bytes": 8, "is_success": False}), encoding="utf-8"
    )
    (results / "tx.bin").write_bytes(b"abcdWXYZ")
    (results / "rx.bin").write_bytes(b"\x00\x00\x00\x00abcd")
    report = analyze_output(out)
    assert report["total_differences"] == 8
    assert report["range_count"] == 1
    assert report["differences"][0]["start"] == 0
    assert report["differences"][0]["end"] == 8
    assert report["differences"][0]["kind"] == "content"


def test_round_outcome_tracks_serial_and_result_changes(
    tmp_path: Path,
) -> None:
    out = tmp_path / "case"
    results = out / "results"
    results.mkdir(parents=True)
    (out / "summary.json").write_text(
        json.dumps({"bytes": 4, "is_success": True}),
        encoding="utf-8",
    )
    (results / "tx.bin").write_bytes(b"abcd")
    (results / "rx.bin").write_bytes(b"abcd")
    (out / "tx.log").write_text(
        "\x1b[32m00:00:01\x1b[0m [images.py:1|INFO] 启动\n"
        "TX interface ready\n"
        "l2test[55]: Waiting for connection ...\n"
        "TX bytes=4\n"
        "DONE layer=eth role=tx rc=0\n",
        encoding="utf-8",
    )
    (out / "rx.log").write_text(
        "RX interface ready\n"
        "[    5.125240] Bluetooth: hci0: Opcode 0x0c03 failed: -110\n"
        "RX bytes=4 verify=ok\n",
        encoding="utf-8",
    )
    first = analyze_round_outcome(out)
    assert first["has_change"] is False
    assert first["status"] == "ok"
    assert first["tx_serial"] == (
        "TX bytes=4",
        "DONE layer=eth role=tx rc=0",
    )
    assert first["rx_kernel"] == (
        "Bluetooth: hci0: Opcode 0x0c03 failed: -110",
    )
    (out / "rx.log").write_text(
        "RX interface ready\n"
        "[    9.999999] Bluetooth: hci0: Opcode 0x0c03 failed: -110\n"
        "RX bytes=4 verify=ok\n",
        encoding="utf-8",
    )
    assert analyze_round_outcome(out)["signature"] == first["signature"]
    (out / "rx.log").write_text(
        "RX interface ready\n"
        "[    5.125240] Bluetooth: hci0: Opcode 0x0c13 failed: -110\n"
        "RX bytes=4 verify=ok\n",
        encoding="utf-8",
    )
    assert analyze_round_outcome(out)["signature"] != first["signature"]
    (out / "rx.log").write_text(
        "RX interface ready\nFAIL layer=eth role=rx rc=1 reason=verify\n",
        encoding="utf-8",
    )
    second = analyze_round_outcome(out)
    assert second["has_change"] is True
    assert second["serial_failure"] is True
    assert second["status"] == "endpoint_fail"
    assert second["signature"] != first["signature"]


def test_pure_idle_timeout_collapses_varying_kernel_lines(
    tmp_path: Path,
) -> None:
    first_dir = tmp_path / "first"
    second_dir = tmp_path / "second"
    for out, kernel_line in (
        (first_dir, "Bluetooth: Wrong link type (-22)"),
        (second_dir, "Bluetooth: Unknown BR/EDR signaling command 0xaf"),
    ):
        out.mkdir(parents=True)
        (out / "summary.json").write_text(
            json.dumps(
                {
                    "bytes": 127,
                    "is_success": False,
                    "timed_out": True,
                    "timeout_layer": "idle",
                }
            ),
            encoding="utf-8",
        )
        (out / "tx.log").write_text(
            f"TX interface ready\n[    2.665760] {kernel_line}\n",
            encoding="utf-8",
        )
        (out / "rx.log").write_text(
            f"RX interface ready\n[    2.676010] {kernel_line}\n",
            encoding="utf-8",
        )
    first = analyze_round_outcome(first_dir)
    second = analyze_round_outcome(second_dir)
    assert first["status"] == "timeout(idle)"
    assert second["status"] == "timeout(idle)"
    assert first["signature"] == second["signature"]


def test_round_outcome_reads_block_trace_coverage(tmp_path: Path) -> None:
    out = tmp_path / "case"
    results = out / "results"
    results.mkdir(parents=True)
    (out / "summary.json").write_text(
        json.dumps({"bytes": 4, "is_success": True}),
        encoding="utf-8",
    )
    (results / "tx.bin").write_bytes(b"abcd")
    (results / "rx.bin").write_bytes(b"abcd")
    BlockTraceArchive(out / "traces" / "tx.trace").save(
        BlockTraceData(records=(BlockTraceRecord(0x8000_0000, 8, 0),))
    )
    outcome = analyze_round_outcome(out)
    assert outcome["block_tokens"] == ("block:0x0000000080000000",)
    assert outcome["block_coverage"]["tx"]["block_count"] == 1
    assert outcome["block_coverage"]["tx"]["covered_bytes"] == 8
    assert "rx" not in outcome["block_coverage"]


def test_kernel_coverage_filters_kernel_region_and_formats_line(
    tmp_path: Path,
) -> None:
    out = tmp_path / "case"
    out.mkdir()
    kernel = tmp_path / "Image"
    kernel.write_bytes(b"\x00" * 0x1000)
    base = configs_gen.RAM_BASE + configs_gen.FW_RESERVED_MEM_SIZE
    BlockTraceArchive(out / "traces" / "tx.trace").save(
        BlockTraceData(
            records=(
                BlockTraceRecord(base + 0x40, 0x100, 0),
                BlockTraceRecord(0x1000, 0x10, 0),
            )
        )
    )
    image = SimpleNamespace(kernel=kernel)
    config = SimpleNamespace(
        deployment=SimpleNamespace(sender=image, receiver=image)
    )
    coverage = read_kernel_coverage(config, out)
    assert list(coverage) == ["tx"]
    tx = coverage["tx"]
    assert tx.report.block_count == 1
    assert tx.report.covered_bytes == 0x100
    assert tx.coverage_ratio == 0.0625
    outcome = {
        "status": "timeout(idle)",
        "signature": "deadbeef",
        "kernel_coverage": {"tx": tx.to_json()},
    }
    line = round_result_line(
        SimpleNamespace(bytes=1231, chunk_size=65527),
        1,
        outcome,
    )
    assert line == (
        "test-proto<1231,65527>#1, upd(status,sig): "
        "timeout(idle)-deadbeef, kern_cov(tx,rx): 6.250000e+00%"
    )


def test_kernel_coverage_text_preserves_small_growth() -> None:
    outcome = {
        "status": "timeout(idle)",
        "signature": "deadbeef",
        "kernel_coverage": {
            "tx": {"coverage_ratio": 0.0052005},
            "rx": {"coverage_ratio": 0.000000123},
        },
    }
    line = round_result_line(
        SimpleNamespace(bytes=1231, chunk_size=65527),
        1,
        outcome,
    )
    assert line.endswith(", kern_cov(tx,rx): 5.200500e-01%,1.230000e-05%")
