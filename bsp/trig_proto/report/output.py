# SPDX-LICENSE-IDENTIFIER: MIT
"""TX 与 RX 载荷结果的离线比较与差异报告."""

from __future__ import annotations

import json
from pathlib import Path

from bsp.trig_proto.consts import (
    DIFF_CHUNK_BYTES,
    MAX_DIFF_RANGES,
    RESULT_DIR,
)
from bsp.trig_proto.crash import parse_crash
from bsp.trig_proto.types import CrashInfo
from pyremu.utils.compare import diff_ranges
from pyremu.utils.file_ops import read_text_safe

ReportPaths = tuple[Path, Path]


def analyze_output(
    output_dir: Path,
    result_paths: dict[str, Path] | None = None,
) -> dict:
    """读取 TX/RX 结果文件并给出压缩后的差异区间; 内核崩溃时跳过比较."""
    return analyze_output_from_logs(output_dir, None, result_paths)


def analyze_output_from_logs(
    output_dir: Path,
    log_texts: dict[str, str] | None,
    result_paths: dict[str, Path] | None = None,
) -> dict:
    """读取结果文件与给定日志文本并给出载荷差异."""
    summary_path = output_dir / "summary.json"
    if not summary_path.exists():
        return {
            "differences": [],
            "total_differences": 0,
            "range_count": 0,
            "is_crashed": False,
            "crash": None,
        }
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    crash = crash_info(output_dir, log_texts)
    if crash is not None:
        return {
            "differences": [],
            "total_differences": 0,
            "range_count": 0,
            "is_crashed": True,
            "crash": crash,
        }
    tx_path, rx_path = resolve_result_paths(output_dir, result_paths)
    if not tx_path.exists() or not rx_path.exists():
        return {
            "differences": [],
            "total_differences": 0,
            "range_count": 0,
            "is_crashed": False,
            "crash": None,
        }
    total_bytes = int(summary.get("payload_bytes", 0))
    if same_prefix(tx_path, rx_path, total_bytes):
        return {
            "differences": [],
            "total_differences": 0,
            "range_count": 0,
            "is_crashed": False,
            "crash": None,
        }
    tx_data = tx_path.read_bytes()[:total_bytes]
    rx_data = rx_path.read_bytes()[:total_bytes]
    diff = diff_ranges(
        tx_data,
        rx_data,
        chunk_size=DIFF_CHUNK_BYTES,
        max_ranges=MAX_DIFF_RANGES,
    )
    ranges = [
        format_range(tx_data, rx_data, item.start, item.end)
        for item in diff.ranges
    ]
    return {
        "differences": ranges,
        "total_differences": diff.total,
        "range_count": diff.range_count,
        "is_crashed": False,
        "crash": None,
    }


def resolve_result_paths(
    output_dir: Path,
    result_paths: dict[str, Path] | None,
) -> ReportPaths:
    if result_paths is not None:
        return result_paths["tx"], result_paths["rx"]
    result_dir = output_dir / RESULT_DIR
    return result_dir / "tx.bin", result_dir / "rx.bin"


def same_prefix(
    left_path: Path,
    right_path: Path,
    length: int,
) -> bool:
    """分块比较两个文件的前 length 字节; 不把整个文件读入内存."""
    with left_path.open("rb") as left, right_path.open("rb") as right:
        remaining = length
        while remaining > 0:
            size = min(DIFF_CHUNK_BYTES, remaining)
            left_chunk = left.read(size)
            right_chunk = right.read(size)
            if left_chunk != right_chunk:
                return False
            if not left_chunk:
                return True
            remaining -= len(left_chunk)
    return True


def format_range(
    left: bytes,
    right: bytes,
    start: int,
    end: int,
) -> dict:
    tx_value = left[start] if start < len(left) else None
    rx_value = right[start] if start < len(right) else None
    left_part = left[start:end]
    right_part = right[start:end]
    left_zero = bool(left_part) and left_part.count(0) == len(left_part)
    right_zero = bool(right_part) and right_part.count(0) == len(right_part)
    if left_zero and not right_zero:
        kind = "tx_zero"
    elif right_zero and not left_zero:
        kind = "rx_zero"
    else:
        kind = "content"
    return {
        "start": start,
        "end": end,
        "count": end - start,
        "tx": tx_value,
        "rx": rx_value,
        "kind": kind,
    }


def crash_info(
    output_dir: Path,
    log_texts: dict[str, str] | None,
) -> CrashInfo | None:
    for name in ("tx.log", "rx.log"):
        text = (
            log_texts[name]
            if log_texts is not None
            else (read_text_safe(output_dir / name) or "")
        )
        if not text:
            continue
        crash = parse_crash(text)
        if crash.is_crash:
            return crash
    return None


def format_report(report: dict) -> list[str]:
    """把载荷差异格式化为总数、区间数与区间摘要."""
    if report.get("is_crashed"):
        crash: CrashInfo | None = report.get("crash")
        if crash is None:
            return []
        lines = [f"test-proto: kernel crash detected marker={crash.marker}"]
        if crash.epc or crash.comm:
            lines.append(
                f"test-proto:   epc={crash.epc or '-'} comm={crash.comm or '-'}"
            )
        lines.extend(f"test-proto:   {item}" for item in crash.call_trace[:5])
        if len(crash.call_trace) > 5:
            lines.append(
                f"test-proto:   其余 {len(crash.call_trace) - 5} 行调用栈"
            )
        return lines
    if not report["total_differences"]:
        return []
    lines = [
        f"test-proto: payload differences count={report['total_differences']}"
    ]
    range_count = report.get("range_count", len(report["differences"]))
    lines.append(
        f"test-proto:   ranges={range_count} "
        f"stored={len(report['differences'])}"
    )
    for item in report["differences"]:
        tx_value = "-" if item["tx"] is None else f"0x{item['tx']:02x}"
        rx_value = "-" if item["rx"] is None else f"0x{item['rx']:02x}"
        lines.append(
            f"test-proto:   start={item['start']} end={item['end']} "
            f"count={item['count']} kind={item['kind']} "
            f"tx={tx_value} rx={rx_value}"
        )
    return lines


__all__ = [
    "analyze_output",
    "analyze_output_from_logs",
    "crash_info",
    "format_range",
    "format_report",
    "resolve_result_paths",
    "same_prefix",
]
