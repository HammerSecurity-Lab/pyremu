"""运行后离线载荷差异检查的用例."""

from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace

from bsp.trig_proto.config import endpoint_platform_params
from bsp.trig_proto.report import (
    analyze_output,
    analyze_round_outcome,
    format_report,
)
from bsp.trig_proto.rounds import finish_round, round_result_line
from bsp.trig_proto.types import (
    RunConfig,
    RunPaths,
    TimeoutConfig,
    TransportConfig,
)
from pyremu import configs_gen
from pyremu.basic_types import AddrRange
from pyremu.trace import (
    BlockTraceArchive,
    BlockTraceData,
    BlockTraceRecord,
)


def _write_outcome_case(
    out: Path,
    summary: dict,
    tx_result: bytes = b"abcd",
    rx_result: bytes = b"abcd",
    tx_log: str = "TX interface ready\n",
) -> dict:
    results = out / "results"
    results.mkdir(parents=True)
    (out / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    (results / "tx.bin").write_bytes(tx_result)
    (results / "rx.bin").write_bytes(rx_result)
    (out / "tx.log").write_text(tx_log, encoding="utf-8")
    (out / "rx.log").write_text("RX interface ready\n", encoding="utf-8")
    return analyze_round_outcome(out)


def test_report_compares_saved_tx_rx_results(tmp_path: Path) -> None:
    out = tmp_path / "case"
    results = out / "results"
    results.mkdir(parents=True)
    (out / "summary.json").write_text(
        json.dumps({"payload_bytes": 4, "is_success": True}), encoding="utf-8"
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
        json.dumps({"payload_bytes": 2, "is_success": True}), encoding="utf-8"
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
        json.dumps({"payload_bytes": 4, "is_success": False}), encoding="utf-8"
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
        json.dumps({"payload_bytes": 2, "is_success": False}), encoding="utf-8"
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


def test_report_formats_all_differences_without_writing_file(
    tmp_path: Path,
) -> None:
    out = tmp_path / "case"
    results = out / "results"
    results.mkdir(parents=True)
    (out / "summary.json").write_text(
        json.dumps({"payload_bytes": 2, "is_success": True}), encoding="utf-8"
    )
    (results / "tx.bin").write_bytes(b"ab")
    (results / "rx.bin").write_bytes(b"XY")
    report = analyze_output(out)
    lines = format_report(report)
    assert lines[0] == "test-proto: payload differences count=2"
    assert "ranges=1 stored=1" in lines[1]
    assert "start=0 end=2 count=2" in lines[2]
    assert not list(out.glob("differences*"))


def test_report_groups_zero_runs_and_content_runs(tmp_path: Path) -> None:
    out = tmp_path / "case"
    results = out / "results"
    results.mkdir(parents=True)
    (out / "summary.json").write_text(
        json.dumps({"payload_bytes": 8, "is_success": False}), encoding="utf-8"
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
        json.dumps({"payload_bytes": 4, "is_success": True}),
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
    assert first.has_change is False
    assert first.status == "ok"
    assert first.serial.tx.serial == (
        "TX bytes=4",
        "DONE layer=eth role=tx rc=0",
    )
    assert first.serial.rx.kernel == (
        "Bluetooth: hci0: Opcode 0x0c03 failed: -110",
    )
    (out / "rx.log").write_text(
        "RX interface ready\n"
        "[    9.999999] Bluetooth: hci0: Opcode 0x0c03 failed: -110\n"
        "RX bytes=4 verify=ok\n",
        encoding="utf-8",
    )
    assert analyze_round_outcome(out).signature == first.signature
    (out / "rx.log").write_text(
        "RX interface ready\n"
        "[    5.125240] Bluetooth: hci0: Opcode 0x0c13 failed: -110\n"
        "RX bytes=4 verify=ok\n",
        encoding="utf-8",
    )
    assert analyze_round_outcome(out).signature != first.signature
    (out / "rx.log").write_text(
        "RX interface ready\nFAIL layer=eth role=rx rc=1 reason=verify\n",
        encoding="utf-8",
    )
    second = analyze_round_outcome(out)
    assert second.has_change is False
    assert second.serial.is_failure is True
    assert second.status == "endpoint_fail"
    assert second.signature != first.signature


def test_round_outcome_groups_semantic_responses(tmp_path: Path) -> None:
    summary = {
        "payload_bytes": 4,
        "is_success": True,
        "broker_metrics": {
            "feedback": {
                "ok_resp": 5,
                "invalid_response": 1,
                "unexp_resp": 2,
                "miss_resp": 3,
            }
        },
    }
    outcome = _write_outcome_case(
        tmp_path / "case",
        summary,
        tx_log="TX interface ready\nTX bytes=4\n",
    )
    assert outcome.has_change is True
    assert outcome.semantic.response.to_dict() == {
        "invalid": 1,
        "unexpect": 2,
        "miss": 3,
    }
    assert outcome.status == "resp(invalid=1,unexpect=2,miss=3)"


def test_round_outcome_distinguishes_link_and_parse_stats(
    tmp_path: Path,
) -> None:
    summary = {
        "payload_bytes": 4,
        "is_success": True,
        "broker_metrics": {
            "actions": {
                "pass": 5,
                "drop": 3,
                "delay": 2,
                "duplicate": 1,
                "replay": 1,
                "corrupt": {"invert": 2},
            },
            "parse_status": {
                "ok": 4,
                "truncated": 2,
                "unsupported": 1,
                "unknown": 1,
                "fragmented": 1,
            },
            "corrupt_parse_status": {"truncated": 1},
        },
    }
    outcome = _write_outcome_case(tmp_path / "case", summary)
    assert outcome.protocol == {
        "link": {"delay": 2, "drop": 3, "duplicate": 1, "replay": 1},
        "parse": {
            "fragmented": 1,
            "ok": 4,
            "rejected": 2,
            "truncated": 2,
        },
        "corrupt_parse": {
            "fragmented": 0,
            "ok": 0,
            "rejected": 0,
            "truncated": 1,
        },
    }
    assert outcome.status == "parse_reject(2),parse_truncated(2)"
    assert outcome.has_change is False


def test_finish_round_retains_semantic_anomaly(tmp_path: Path) -> None:
    output = tmp_path / "out"
    scratch = output / ".current-round"
    scratch.mkdir(parents=True)
    (scratch / "summary.json").write_text(
        json.dumps({"is_success": True}), encoding="utf-8"
    )
    config = SimpleNamespace(
        paths=SimpleNamespace(output=output),
        transport=SimpleNamespace(
            protocol="tcp",
            payload_bytes=4,
            chunk_size=512,
        ),
    )
    outcome = SimpleNamespace(
        is_crashed=False,
        difference_count=0,
        signature="0123456789abcdef",
        status="resp(invalid=0,unexpect=1,miss=0)",
        protocol={},
        semantic=SimpleNamespace(brief=None),
        has_change=True,
        has_protocol_anomaly=lambda: True,
    )

    retained, record = finish_round(config, scratch, outcome, 1, True)

    assert retained is not None
    assert record is not None
    assert record["kind"] == "semantic"
    assert (output / retained / "summary.json").is_file()
    assert not scratch.exists()


def _write_timeout_case(out: Path, kernel_line: str) -> None:
    summary = {
        "payload_bytes": 127,
        "is_success": False,
        "timed_out": True,
        "timeout_layer": "idle",
    }
    _write_outcome_case(
        out,
        summary,
        tx_log=f"TX interface ready\n[    2.665760] {kernel_line}\n",
    )
    (out / "rx.log").write_text(
        f"RX interface ready\n[    2.676010] {kernel_line}\n",
        encoding="utf-8",
    )


def test_pure_idle_timeout_collapses_varying_kernel_lines(
    tmp_path: Path,
) -> None:
    first_dir = tmp_path / "first"
    second_dir = tmp_path / "second"
    _write_timeout_case(first_dir, "Bluetooth: Wrong link type (-22)")
    _write_timeout_case(
        second_dir,
        "Bluetooth: Unknown BR/EDR signaling command 0xaf",
    )
    first = analyze_round_outcome(first_dir)
    second = analyze_round_outcome(second_dir)
    assert first.status == "timeout(idle)"
    assert second.status == "timeout(idle)"
    assert first.signature == second.signature
    assert first.has_change is False
    assert second.has_change is False


def _timeout_summary(unexpect: int) -> dict:
    return {
        "payload_bytes": 4,
        "is_success": False,
        "timed_out": True,
        "timeout_layer": "idle",
        "broker_metrics": {"feedback": {"ok_resp": 1, "unexp_resp": unexpect}},
    }


def test_timeout_with_partial_result_is_not_change(tmp_path: Path) -> None:
    first = _write_outcome_case(
        tmp_path / "first",
        _timeout_summary(2),
        rx_result=b"a",
        tx_log="TX interface ready\n[    1.000] Warning A\n",
    )
    second = _write_outcome_case(
        tmp_path / "second",
        _timeout_summary(5),
        rx_result=b"a",
        tx_log="TX interface ready\n[    1.000] Warning B\n",
    )
    assert first.has_change is False
    assert first.status == "timeout(idle)"
    assert first.difference_count == 0
    assert first.semantic.response.to_dict() == {
        "invalid": 0,
        "unexpect": 0,
        "miss": 0,
    }
    assert first.signature == second.signature


def test_endpoint_fail_with_partial_result_is_not_change(
    tmp_path: Path,
) -> None:
    outcome = _write_outcome_case(
        tmp_path / "case",
        {"payload_bytes": 4, "is_success": False},
        rx_result=b"a",
        tx_log=(
            "TX interface ready\nFAIL layer=eth role=tx rc=1 reason=verify\n"
        ),
    )
    assert outcome.has_change is False
    assert outcome.status == "endpoint_fail"
    assert outcome.difference_count == 0


def _semantic_summary(unexpect: int) -> dict:
    return {
        "payload_bytes": 4,
        "is_success": True,
        "broker_metrics": {"feedback": {"unexp_resp": unexpect}},
    }


def test_semantic_response_counts_share_signature(tmp_path: Path) -> None:
    first = _write_outcome_case(
        tmp_path / "first",
        _semantic_summary(2),
    )
    second = _write_outcome_case(
        tmp_path / "second",
        _semantic_summary(3),
    )
    assert first.semantic.response.unexpect == 2
    assert second.semantic.response.unexpect == 3
    assert first.signature == second.signature


def test_round_outcome_reads_block_trace_coverage(tmp_path: Path) -> None:
    out = tmp_path / "case"
    results = out / "results"
    results.mkdir(parents=True)
    (out / "summary.json").write_text(
        json.dumps({"payload_bytes": 4, "is_success": True}),
        encoding="utf-8",
    )
    (results / "tx.bin").write_bytes(b"abcd")
    (results / "rx.bin").write_bytes(b"abcd")
    BlockTraceArchive(out / "traces" / "tx.trace").save(
        BlockTraceData(records=(BlockTraceRecord(0x8000_0000, 8, 0),))
    )
    outcome = analyze_round_outcome(out)
    assert outcome.coverage.update.blocks == frozenset({0x8000_0000})
    assert outcome.coverage.block.sender is not None
    summary = outcome.coverage.block.sender.to_summary_json()
    assert summary["block_count"] == 1
    assert summary["covered_bytes"] == 8
    assert outcome.coverage.block.receiver is None


def test_kernel_coverage_filters_kernel_region_and_formats_line(
    tmp_path: Path,
) -> None:
    out = tmp_path / "case"
    out.mkdir()
    kernel = tmp_path / "Image"
    kernel.write_bytes(b"\x00" * 0x1000)
    base = configs_gen.KERNEL_LOAD_ADDR
    BlockTraceArchive(out / "traces" / "tx.trace").save(
        BlockTraceData(
            records=(
                BlockTraceRecord(base + 0x40, 0x100, 0),
                BlockTraceRecord(0x1000, 0x10, 0),
            )
        )
    )
    image = SimpleNamespace(
        kernel_path=kernel,
        platform=endpoint_platform_params(),
        kernel_range=lambda: AddrRange(base, 0x1000),
    )
    config = RunConfig(
        deployment=SimpleNamespace(sender=image, receiver=image),
        paths=RunPaths(output=out),
        transport=TransportConfig(payload_bytes=0),
        timeouts=TimeoutConfig(timeout_s=1),
    )
    coverage = config.read_kernel_coverage()
    assert list(coverage) == ["tx"]
    tx = coverage["tx"]
    assert tx.report.block_count == 1
    assert tx.report.covered_bytes == 0x100
    assert tx.coverage_ratio == 0.0625
    outcome = SimpleNamespace(
        status="timeout(idle)",
        signature="deadbeef",
        coverage=SimpleNamespace(kernel={"tx": tx.to_json()}),
    )
    line = round_result_line(
        SimpleNamespace(
            transport=SimpleNamespace(payload_bytes=1231, chunk_size=65527)
        ),
        1,
        outcome,
    )
    assert line == (
        "test-proto<1231,65527>#1, upd(status,sig): "
        "timeout(idle)-deadbeef, kern_cov(tx,rx): 6.250000e+00%"
    )


def test_kernel_coverage_text_preserves_small_growth() -> None:
    outcome = SimpleNamespace(
        status="timeout(idle)",
        signature="deadbeef",
        coverage=SimpleNamespace(
            kernel={
                "tx": {"coverage_ratio": 0.0052005},
                "rx": {"coverage_ratio": 0.000000123},
            }
        ),
    )
    line = round_result_line(
        SimpleNamespace(
            transport=SimpleNamespace(payload_bytes=1231, chunk_size=65527)
        ),
        1,
        outcome,
    )
    assert line.endswith(", kern_cov(tx,rx): 5.200500e-01%,1.230000e-05%")


def test_reportable_change_skips_semantic_only_updates(
    tmp_path: Path,
) -> None:
    outcome = _write_outcome_case(
        tmp_path / "case",
        {"payload_bytes": 4, "is_success": True},
    )
    assert not outcome.has_reportable_change()
    assert replace(outcome, is_crashed=True).has_reportable_change()
    assert replace(outcome, difference_count=1).has_reportable_change()
    assert replace(
        outcome,
        semantic=replace(outcome.semantic, mismatches=1),
    ).has_reportable_change()
    assert not replace(outcome, timed_out=True).has_reportable_change()
    assert not replace(
        outcome,
        serial=replace(outcome.serial, is_failure=True),
    ).has_reportable_change()
    assert not replace(outcome, is_success=False).has_reportable_change()
