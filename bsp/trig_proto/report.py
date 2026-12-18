"""运行结束后离线比较 TX 与 RX 保存的载荷结果."""

from __future__ import annotations

import argparse
from contextlib import suppress
import json
from pathlib import Path
import re

from bsp.trig_proto.consts import (
    DIFF_CHUNK_BYTES,
    DIFFERENCES_FILE,
    MAX_DIFF_RANGES,
    RESULT_DIR,
    ROLES,
    TRACE_DIR,
)
from bsp.trig_proto.crash import parse_crash
from bsp.trig_proto.types import CrashInfo, KernelCoverage, RunConfig
from pyremu import configs_gen
from pyremu.basic_types import AddrRange
from pyremu.crypto import sha256_hex
from pyremu.proto_diff.fuzz.corpus import block_coverage_tokens
from pyremu.trace.archive import (
    BlockTraceArchive,
    BlockTraceData,
    TraceFormatError,
)
from pyremu.trace.coverage import CoverageReport
from pyremu.utils.compare import diff_ranges
from pyremu.utils.file_ops import read_text_safe

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_LOGGER_LINE_RE = re.compile(r"^\d{2}:\d{2}:\d{2} \[\S+\|\w+\]")
_PROCESS_ID_RE = re.compile(r"^([A-Za-z0-9_.-]+)\[\d+\]:")
_KERNEL_TIME_RE = re.compile(r"^\[\s*\d+\.\d+\]\s*")
_KERNEL_LINE_RE = re.compile(r"^\[\s*\d+\.\d+\]\s*(.*)$")
_FAILURE_MARKERS = ("FAIL ", "verify failed")
_SERIAL_MARKERS = ("TX bytes=", "RX bytes=", "DONE ", "FAIL ")


def analyze_output(
    output_dir: Path,
    result_paths: dict[str, Path] | None = None,
) -> dict:
    """读取 TX/RX 结果文件并给出压缩后的差异区间; 内核崩溃时跳过比较."""
    return _analyze_output(output_dir, None, result_paths)


def _analyze_output(
    output_dir: Path,
    log_texts: dict[str, str] | None,
    result_paths: dict[str, Path] | None = None,
) -> dict:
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
    crash = _crash_info(output_dir, log_texts)
    if crash is not None:
        return {
            "differences": [],
            "total_differences": 0,
            "range_count": 0,
            "is_crashed": True,
            "crash": crash,
        }
    tx_path, rx_path = _resolve_result_paths(output_dir, result_paths)
    if not tx_path.exists() or not rx_path.exists():
        return {
            "differences": [],
            "total_differences": 0,
            "range_count": 0,
            "is_crashed": False,
            "crash": None,
        }
    total_bytes = int(summary.get("bytes", 0))
    if _same_prefix(tx_path, rx_path, total_bytes):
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
        _format_range(tx_data, rx_data, item.start, item.end)
        for item in diff.ranges
    ]
    return {
        "differences": ranges,
        "total_differences": diff.total,
        "range_count": diff.range_count,
        "is_crashed": False,
        "crash": None,
    }


def _resolve_result_paths(
    output_dir: Path,
    result_paths: dict[str, Path] | None,
) -> tuple[Path, Path]:
    if result_paths is not None:
        return result_paths["tx"], result_paths["rx"]
    result_dir = output_dir / RESULT_DIR
    return result_dir / "tx.bin", result_dir / "rx.bin"


def _same_prefix(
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


def _format_range(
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


def write_report(report: dict, output_dir: Path) -> Path | None:
    """把差异区间摘要写入输出目录; 没有差异时不创建文件."""
    lines = format_report(report)
    if not lines:
        return None
    path = output_dir / DIFFERENCES_FILE
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _read_summary(output_dir: Path) -> dict:
    summary_path = output_dir / "summary.json"
    if not summary_path.exists():
        return {}
    try:
        data = json.loads(summary_path.read_text(encoding="utf-8"))
    except OSError, UnicodeDecodeError, json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


def _serial_lines(text: str) -> tuple[str, ...]:
    lines: list[str] = []
    for raw in text.splitlines():
        line = _ANSI_RE.sub("", raw).strip()
        if not line or _LOGGER_LINE_RE.match(line):
            continue
        line = _PROCESS_ID_RE.sub(r"\1[pid]:", line)
        line = _KERNEL_TIME_RE.sub("", line)
        if line.startswith(_SERIAL_MARKERS) or "verify failed" in line:
            lines.append(line)
    return tuple(lines)


def _kernel_lines(text: str) -> tuple[str, ...]:
    """提取内核日志正文, 去掉时间戳前缀与主机日志行."""
    lines: list[str] = []
    for raw in text.splitlines():
        line = _ANSI_RE.sub("", raw).strip()
        match = _KERNEL_LINE_RE.match(line)
        if match is None:
            continue
        content = match.group(1).strip()
        if content:
            lines.append(content)
    return tuple(lines)


def trace_path(output_dir: Path, role: str) -> Path:
    """返回指定角色在输出目录中的基本块轨迹路径."""
    return output_dir / TRACE_DIR / f"{role}.trace"


def read_role_coverage(
    output_dir: Path,
    role: str,
    address_range: AddrRange | None = None,
) -> CoverageReport | None:
    """读取一个角色的基本块轨迹并计算覆盖; 文件不存在时返回 None."""
    path = trace_path(output_dir, role)
    if not path.is_file():
        return None
    with suppress(OSError, TraceFormatError):
        data = BlockTraceArchive(path).load()
        if address_range is not None:
            data = BlockTraceData(
                records=tuple(
                    record
                    for record in data.records
                    if address_range.contains(record.pc)
                ),
                dropped=data.dropped,
                address_range=address_range,
            )
        return CoverageReport.from_trace(data)
    return None


def read_block_coverage(output_dir: Path) -> dict[str, CoverageReport]:
    """读取输出目录下的全部角色覆盖报告."""
    coverage: dict[str, CoverageReport] = {}
    for role in ROLES:
        report = read_role_coverage(output_dir, role)
        if report is not None:
            coverage[role] = report
    return coverage


def kernel_range(config: RunConfig, role: str) -> AddrRange | None:
    """返回端点内核映像所在物理区间; 映像不存在时返回 None."""
    image = (
        config.deployment.sender if role == "tx" else config.deployment.receiver
    )
    try:
        size = image.kernel.stat().st_size
    except OSError:
        return None
    if size <= 0:
        return None
    base = configs_gen.RAM_BASE + configs_gen.FW_RESERVED_MEM_SIZE
    return AddrRange(base, size)


def read_kernel_coverage(
    config: RunConfig,
    output_dir: Path,
) -> dict[str, KernelCoverage]:
    """读取输出目录中两端内核区域的覆盖统计."""
    coverage: dict[str, KernelCoverage] = {}
    for role in ROLES:
        region = kernel_range(config, role)
        if region is None:
            continue
        report = read_role_coverage(output_dir, role, region)
        if report is not None:
            coverage[role] = KernelCoverage(report=report, region=region)
    return coverage


def analyze_round_outcome(
    output_dir: Path,
    result_paths: dict[str, Path] | None = None,
) -> dict:
    """离线提取一轮结果: 载荷差异、串口状态与结果签名."""
    log_texts = {
        name: read_text_safe(output_dir / name) or ""
        for name in ("tx.log", "rx.log")
    }
    report = _analyze_output(output_dir, log_texts, result_paths)
    summary = _read_summary(output_dir)
    tx_lines = _serial_lines(log_texts["tx.log"])
    rx_lines = _serial_lines(log_texts["rx.log"])
    tx_kernel = _kernel_lines(log_texts["tx.log"])
    rx_kernel = _kernel_lines(log_texts["rx.log"])
    serial_failure = any(
        marker in line
        for line in (*tx_lines, *rx_lines)
        for marker in _FAILURE_MARKERS
    )
    is_success = bool(summary.get("is_success", False))
    timed_out = bool(summary.get("timed_out", False))
    is_crashed = bool(report.get("is_crashed", False))
    has_change = bool(
        report.get("total_differences", 0) > 0
        or is_crashed
        or timed_out
        or serial_failure
        or not is_success
    )
    status_parts: list[str] = []
    if is_crashed:
        status_parts.append("crash")
    if timed_out:
        layer = summary.get("timeout_layer") or "未知"
        status_parts.append(f"timeout({layer})")
    difference_total = int(report.get("total_differences", 0))
    if difference_total > 0:
        status_parts.append(f"diff({difference_total}B)")
    if serial_failure or (not is_success and not is_crashed and not timed_out):
        status_parts.append("endpoint_fail")
    if not status_parts:
        status_parts.append("ok")
    coverage = read_block_coverage(output_dir)
    block_tokens = tuple(sorted(block_coverage_tokens(coverage.values())))
    kernel_coverage = summary.get("kernel_coverage")
    if not isinstance(kernel_coverage, dict):
        kernel_coverage = {}
    crash = report.get("crash")
    payload = {
        "differences": report.get("differences", []),
        "total_differences": report.get("total_differences", 0),
        "range_count": report.get("range_count", 0),
        "is_crashed": is_crashed,
        "crash": crash.to_json() if crash is not None else None,
        "is_success": is_success,
        "timed_out": timed_out,
        "timeout_layer": summary.get("timeout_layer"),
        "tx_serial": list(tx_lines),
        "rx_serial": list(rx_lines),
        "tx_kernel": list(tx_kernel),
        "rx_kernel": list(rx_kernel),
    }
    # 纯 idle 超时没有载荷差异时, 两端日志只是不同轮次的链路诊断噪声,
    # 按同一模式计数.
    is_pure_idle_timeout = (
        timed_out
        and summary.get("timeout_layer") == "idle"
        and not is_crashed
        and not serial_failure
        and not report.get("total_differences", 0)
    )
    signature_payload = payload
    if is_pure_idle_timeout:
        signature_payload = {
            **payload,
            "tx_serial": [],
            "rx_serial": [],
            "tx_kernel": [],
            "rx_kernel": [],
        }
    signature = sha256_hex(
        json.dumps(
            signature_payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    )[:16]
    return {
        "signature": signature,
        "has_change": has_change,
        "difference_count": report.get("total_differences", 0),
        "is_crashed": is_crashed,
        "is_success": is_success,
        "timed_out": timed_out,
        "serial_failure": serial_failure,
        "status": ",".join(status_parts),
        "tx_serial": tx_lines,
        "rx_serial": rx_lines,
        "tx_kernel": tx_kernel,
        "rx_kernel": rx_kernel,
        "block_coverage": {
            role: item.to_summary_json()
            for role, item in coverage.items()
        },
        "block_tokens": block_tokens,
        "kernel_coverage": kernel_coverage,
    }


def _crash_info(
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="离线比较协议测试载荷结果")
    parser.add_argument("output", type=Path, help="单次测试的输出目录")
    args = parser.parse_args(argv)
    for line in format_report(analyze_output(args.output)):
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
