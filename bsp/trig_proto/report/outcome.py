# SPDX-LICENSE-IDENTIFIER: MIT
"""单轮测试结果的状态、计数与结果签名汇总."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re

from bsp.trig_proto.report.differential import (
    differential_summary,
    read_differential,
)
from bsp.trig_proto.report.output import analyze_output_from_logs
from bsp.trig_proto.types import BlockCoverage, RunPaths
from pyremu.basic_types import StrValues
from pyremu.crypto import sha256_hex
from pyremu.proto_diff.semantics import FeedbackKind
from pyremu.trace.coverage import CoverageReport, CoverageUpdate
from pyremu.utils.file_ops import read_text_safe
from pyremu.utils.txt_fmt import encode_json

DifferentialPair = tuple[dict | None, dict | None]

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_LOGGER_LINE_RE = re.compile(r"^\d{2}:\d{2}:\d{2} \[\S+\|\w+\]")
_PROCESS_ID_RE = re.compile(r"^([A-Za-z0-9_.-]+)\[\d+\]:")
_KERNEL_TIME_RE = re.compile(r"^\[\s*\d+\.\d+\]\s*")
_KERNEL_LINE_RE = re.compile(r"^\[\s*\d+\.\d+\]\s*(.*)$")
_FAILURE_MARKERS = ("FAIL ", "verify failed")
_SERIAL_MARKERS = ("TX bytes=", "RX bytes=", "DONE ", "FAIL ")


def _read_summary(output_dir: Path) -> dict:
    summary_path = output_dir / "summary.json"
    if not summary_path.exists():
        return {}
    try:
        data = json.loads(summary_path.read_text(encoding="utf-8"))
    except OSError, UnicodeDecodeError, json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


def _semantic_resp(summary: dict) -> dict[str, int]:
    """提取本轮语义模型的异常应答计数."""
    metrics = summary.get("broker_metrics")
    feedback = (
        metrics.get("feedback") if isinstance(metrics, dict) else None
    )
    if not isinstance(feedback, dict):
        feedback = {}
    kinds = (
        ("invalid", FeedbackKind.INVALID_RESPONSE),
        ("unexpect", FeedbackKind.UNEXPECTED_RESPONSE),
        ("miss", FeedbackKind.MISSING_RESPONSE),
    )
    counts: dict[str, int] = {}
    for name, kind in kinds:
        value = feedback.get(kind.value, 0)
        counts[name] = value if isinstance(value, int) else 0
    return counts


def _count_value(value: object) -> int:
    return value if isinstance(value, int) and value > 0 else 0


def _parse_stats(raw: object) -> dict[str, int]:
    status = raw if isinstance(raw, dict) else {}
    reject = (
        _count_value(status.get("unsupported"))
        + _count_value(status.get("unknown"))
    )
    return {
        "fragmented": _count_value(status.get("fragmented")),
        "ok": _count_value(status.get("ok")),
        "rejected": reject,
        "truncated": _count_value(status.get("truncated")),
    }


def _protocol_stats(summary: dict) -> dict:
    """提取链路动作与协议解析状态分类统计."""
    metrics = summary.get("broker_metrics")
    metrics = metrics if isinstance(metrics, dict) else {}
    actions = metrics.get("actions")
    actions = actions if isinstance(actions, dict) else {}
    link = {
        name: _count_value(actions.get(name))
        for name in ("delay", "drop", "duplicate", "replay")
    }
    return {
        "link": link,
        "parse": _parse_stats(metrics.get("parse_status")),
        "corrupt_parse": _parse_stats(metrics.get("corrupt_parse_status")),
    }


def _protocol_status_tokens(protocol: dict) -> list[str]:
    tokens: list[str] = []
    parse = protocol["parse"]
    if parse["rejected"]:
        tokens.append(f"parse_reject({parse['rejected']})")
    if parse["truncated"]:
        tokens.append(f"parse_truncated({parse['truncated']})")
    return tokens


@dataclass(frozen=True, slots=True)
class ResponseCounts:
    """一轮语义应答异常计数."""

    invalid: int
    unexpect: int
    miss: int

    def any(self) -> bool:
        return bool(self.invalid or self.unexpect or self.miss)

    def to_dict(self) -> dict[str, int]:
        return {
            "invalid": self.invalid,
            "unexpect": self.unexpect,
            "miss": self.miss,
        }


@dataclass(frozen=True, slots=True)
class EndpointLog:
    """单个端点的串口与内核日志."""

    serial: StrValues
    kernel: StrValues


@dataclass(frozen=True, slots=True)
class SerialOutcome:
    """一轮两端串口输出与失败标记."""

    tx: EndpointLog
    rx: EndpointLog
    is_failure: bool


@dataclass(frozen=True, slots=True)
class CoverageOutcome:
    """一轮基本块与内核覆盖结果."""

    block: BlockCoverage
    update: CoverageUpdate
    kernel: dict


@dataclass(frozen=True, slots=True)
class SemanticOutcome:
    """一轮语义应答与差分结果."""

    response: ResponseCounts
    differential: dict | None
    brief: dict | None
    mismatches: int


@dataclass(slots=True)
class ClosureRecord:
    """闭包中按结果签名登记的一条记录."""

    signature: str
    status: str
    protocol: dict
    differential: dict | None
    first_round: int
    count: int = 1

    def to_json(self) -> dict:
        return {
            "signature": self.signature,
            "status": self.status,
            "protocol": self.protocol,
            "differential": self.differential,
            "first_round": self.first_round,
            "count": self.count,
        }


@dataclass(frozen=True, slots=True)
class RoundOutcome:
    """一轮测试的载荷差异、串口状态、覆盖与结果签名汇总."""

    signature: str
    has_change: bool
    difference_count: int
    is_crashed: bool
    is_success: bool
    timed_out: bool
    timeout_layer: str | None
    status: str
    serial: SerialOutcome
    coverage: CoverageOutcome
    semantic: SemanticOutcome
    protocol: dict
    timings: dict

    def has_protocol_anomaly(self) -> bool:
        """返回本轮结果是否包含语义应答异常或语义差分不匹配."""
        return (
            self.semantic.response.any()
            or self.semantic.mismatches > 0
        )

    def has_reportable_change(self) -> bool:
        """返回本轮是否包含需要立即输出的崩溃或载荷差异."""
        return bool(
            self.is_crashed
            or self.difference_count > 0
            or self.semantic.mismatches > 0
        )


def _serial_lines(text: str) -> StrValues:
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


def _kernel_lines(text: str) -> StrValues:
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


def _diff_brief(
    output_dir: Path,
    summary: dict,
    is_incomplete: bool,
) -> DifferentialPair:
    if is_incomplete:
        return None, None
    differential = read_differential(output_dir)
    brief = differential_summary(differential)
    if brief is None and isinstance(summary.get("differential"), dict):
        brief = summary["differential"]
    return differential, brief


def _read_block_coverage(output_dir: Path) -> BlockCoverage:
    paths = RunPaths(output_dir)
    return BlockCoverage(
        sender=CoverageReport.read_trace(paths.trace_path("tx")),
        receiver=CoverageReport.read_trace(paths.trace_path("rx")),
    )


def analyze_round_outcome(
    output_dir: Path,
    result_paths: dict[str, Path] | None = None,
    coverage: BlockCoverage | None = None,
) -> RoundOutcome:
    """离线提取一轮结果: 载荷差异、串口状态与结果签名."""
    log_texts = {
        name: read_text_safe(output_dir / name) or ""
        for name in ("tx.log", "rx.log")
    }
    report = analyze_output_from_logs(output_dir, log_texts, result_paths)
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
    is_incomplete = bool(
        not is_crashed
        and (timed_out or serial_failure or not is_success)
    )
    resp = _semantic_resp(summary)
    if is_incomplete:
        resp = {name: 0 for name in resp}
    protocol = _protocol_stats(summary)
    differential, diff_brief = _diff_brief(
        output_dir,
        summary,
        is_incomplete,
    )
    mismatch_count = (
        int(diff_brief.get("mismatch_count", 0))
        if diff_brief is not None
        else 0
    )
    difference_total = (
        0
        if is_incomplete
        else int(report.get("total_differences", 0))
    )
    has_change = bool(
        difference_total > 0
        or is_crashed
        or mismatch_count > 0
        or any(resp.values())
    )
    status_parts: list[str] = []
    if is_crashed:
        status_parts.append("crash")
    if timed_out:
        layer = summary.get("timeout_layer") or "未知"
        status_parts.append(f"timeout({layer})")
    if difference_total > 0:
        status_parts.append(f"diff({difference_total}B)")
    if mismatch_count > 0:
        status_parts.append(f"semantic_diff({mismatch_count})")
    if any(resp.values()):
        status_parts.append(
            f"resp(invalid={resp['invalid']},"
            f"unexpect={resp['unexpect']},miss={resp['miss']})"
        )
    status_parts.extend(_protocol_status_tokens(protocol))
    if serial_failure or (not is_success and not is_crashed and not timed_out):
        status_parts.append("endpoint_fail")
    if not status_parts:
        status_parts.append("ok")
    if coverage is None:
        coverage = _read_block_coverage(output_dir)
    kernel_coverage = summary.get("kernel_coverage")
    if not isinstance(kernel_coverage, dict):
        kernel_coverage = {}
    crash = report.get("crash")
    signature_resp = {name: bool(value) for name, value in resp.items()}
    payload = {
        "differences": [] if is_incomplete else report.get("differences", []),
        "total_differences": difference_total,
        "range_count": 0 if is_incomplete else report.get("range_count", 0),
        "is_crashed": is_crashed,
        "crash": crash.to_json() if crash is not None else None,
        "is_success": is_success,
        "timed_out": timed_out,
        "timeout_layer": summary.get("timeout_layer"),
        "tx_serial": list(tx_lines),
        "rx_serial": list(rx_lines),
        "tx_kernel": list(tx_kernel),
        "rx_kernel": list(rx_kernel),
        "resp": signature_resp,
        "differential": diff_brief if not is_incomplete else None,
    }
    # 未完成的传输缺少载荷结果, 两端日志与语义计数只是链路诊断噪声.
    signature_payload = payload
    if is_incomplete:
        signature_payload = {
            **payload,
            "tx_serial": [],
            "rx_serial": [],
            "tx_kernel": [],
            "rx_kernel": [],
        }
    signature = sha256_hex(
        encode_json(signature_payload, is_sorted=True, is_compact=True)
    )[:16]
    return RoundOutcome(
        signature=signature,
        has_change=has_change,
        difference_count=difference_total,
        is_crashed=is_crashed,
        is_success=is_success,
        timed_out=timed_out,
        timeout_layer=summary.get("timeout_layer"),
        status=",".join(status_parts),
        serial=SerialOutcome(
            tx=EndpointLog(serial=tx_lines, kernel=tx_kernel),
            rx=EndpointLog(serial=rx_lines, kernel=rx_kernel),
            is_failure=serial_failure,
        ),
        coverage=CoverageOutcome(
            block=coverage,
            update=coverage.coverage_update(),
            kernel=kernel_coverage,
        ),
        semantic=SemanticOutcome(
            response=ResponseCounts(
                invalid=resp["invalid"],
                unexpect=resp["unexpect"],
                miss=resp["miss"],
            ),
            differential=differential,
            brief=diff_brief,
            mismatches=mismatch_count,
        ),
        protocol=protocol,
        timings=summary.get("timings", {}),
    )


__all__ = [
    "ClosureRecord",
    "CoverageOutcome",
    "EndpointLog",
    "ResponseCounts",
    "RoundOutcome",
    "SemanticOutcome",
    "SerialOutcome",
    "analyze_round_outcome",
]
