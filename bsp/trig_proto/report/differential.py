# SPDX-LICENSE-IDENTIFIER: MIT
"""事件日志差分报告与跨操作系统响应流程比较."""

from __future__ import annotations

from pathlib import Path

from bsp.trig_proto.consts import (
    DIFFERENTIAL_FILE,
    PROTOCOL_FRAME_PROFILE,
)
from pyremu.crypto import sha256_hex
from pyremu.proto_diff.differential.compare import compare_logs
from pyremu.proto_diff.differential.response import ResponseFlowReport
from pyremu.proto_diff.event_log import read_log
from pyremu.proto_diff.protocols import registry
from pyremu.utils.file_ops import read_text_safe, write_text_atomic
from pyremu.utils.txt_fmt import decode_json, encode_json


def write_differential_report(
    output_dir: Path,
    reference_log: Path,
    protocol: str,
    semantic_timeout_ms: int | None = None,
) -> dict:
    """比较当前轮事件日志与参考日志并写入差分报告."""
    profile = registry.frame_profile(PROTOCOL_FRAME_PROFILE[protocol])
    current_log = read_log(output_dir / "broker.jsonl.gz")
    reference = read_log(reference_log)
    report = compare_logs(
        current_log,
        reference,
        profile.normalizers(True, semantic_timeout_ms),
        profile.comparators("semantic"),
    )
    data = report.as_dict()
    data["response_flow"] = ResponseFlowReport.from_logs(
        current_log,
        reference,
    ).as_dict()
    write_text_atomic(
        output_dir / DIFFERENTIAL_FILE,
        encode_json(data, indent=2) + "\n",
    )
    return data


def read_differential(output_dir: Path) -> dict | None:
    text = read_text_safe(output_dir / DIFFERENTIAL_FILE)
    if text is None:
        return None
    data = decode_json(text)
    return data if isinstance(data, dict) else None


def differential_mismatch_count(differential: dict | None) -> int:
    if not differential:
        return 0
    count = len(differential.get("mismatches", ()))
    response_flow = differential.get("response_flow")
    if isinstance(response_flow, dict):
        count += len(response_flow.get("mismatches", ()))
    return count


def differential_summary(differential: dict | None) -> dict | None:
    """返回写入轮次签名与保留记录的差分摘要."""
    if differential is None:
        return None
    mismatches = differential.get("mismatches", ())
    response_flow = differential.get("response_flow")
    flow_mismatches = (
        response_flow.get("mismatches", ())
        if isinstance(response_flow, dict)
        else ()
    )
    rules: dict[str, int] = {}
    for item in (*mismatches, *flow_mismatches):
        if not isinstance(item, dict):
            continue
        rule = item.get("rule")
        if isinstance(rule, str) and rule:
            rules[rule] = rules.get(rule, 0) + 1
    return {
        "trace_count": len(mismatches),
        "response_flow_count": len(flow_mismatches),
        "mismatch_count": len(mismatches) + len(flow_mismatches),
        "rules": dict(sorted(rules.items())),
        "digest": sha256_hex(
            encode_json(
                differential,
                is_sorted=True,
                is_compact=True,
            )
        )[:16],
    }


def _os_pair_dirs(output_root: Path) -> dict[str, Path]:
    """返回输出根目录下的操作系统组合目录, 键为发送端-接收端."""
    pairs: dict[str, Path] = {}
    if not output_root.is_dir():
        return pairs
    for path in sorted(output_root.glob("os-*")):
        if path.is_dir():
            pairs[path.name[3:]] = path
    return pairs


def _os_case_logs(pair_dir: Path) -> dict[str, Path]:
    """返回一个操作系统组合目录下各字节数与分块大小用例的事件日志."""
    logs: dict[str, Path] = {}
    direct = pair_dir / "broker.jsonl.gz"
    if direct.is_file():
        logs[""] = direct
    for case_dir in sorted(pair_dir.glob("size-*-chunk-*")):
        log_path = case_dir / "broker.jsonl.gz"
        if case_dir.is_dir() and log_path.is_file():
            logs[case_dir.name] = log_path
    return logs


def _validate_reference_pair(reference_pair: str) -> None:
    tx_os, separator, rx_os = reference_pair.partition("-")
    if not separator or not tx_os or not rx_os or "-" in rx_os:
        raise ValueError(
            f"无效的差分参考组合: {reference_pair}, 应为 发送端-接收端"
        )


def _case_protocol(log_path: Path) -> str | None:
    summary_path = log_path.parent / "summary.json"
    text = read_text_safe(summary_path)
    if text is None:
        return None
    data = decode_json(text)
    if not isinstance(data, dict):
        return None
    protocol = data.get("frame")
    if not isinstance(protocol, str):
        return None
    return protocol if protocol in PROTOCOL_FRAME_PROFILE else None


def _compare_os_trace(
    reference_log,
    candidate_log,
    protocol: str | None,
    semantic_timeout_ms: int | None,
):
    if protocol is None:
        return None
    profile = registry.frame_profile(PROTOCOL_FRAME_PROFILE[protocol])
    return compare_logs(
        reference_log,
        candidate_log,
        profile.normalizers(True, semantic_timeout_ms),
        profile.comparators("semantic"),
    )


def compare_os_outputs(
    output_root: Path,
    reference_pair: str,
    semantic_timeout_ms: int | None = None,
) -> dict:
    """比较其余操作系统组合相对参考组合的协议轨迹与响应流程."""
    _validate_reference_pair(reference_pair)
    pairs = _os_pair_dirs(output_root)
    reference_dir = pairs.get(reference_pair)
    if reference_dir is None:
        raise ValueError(f"输出目录中没有参考组合: {reference_pair}")
    other_pairs = sorted(pair for pair in pairs if pair != reference_pair)
    if not other_pairs:
        raise ValueError("响应差分检查需要至少两个操作系统组合")
    reference_logs = _os_case_logs(reference_dir)
    cases: list[dict] = []
    for case_name in sorted(reference_logs):
        reference_log = read_log(reference_logs[case_name])
        protocol = _case_protocol(reference_logs[case_name])
        for pair_name in other_pairs:
            candidate_path = _os_case_logs(pairs[pair_name]).get(case_name)
            if candidate_path is None:
                continue
            candidate_log = read_log(candidate_path)
            report = ResponseFlowReport.from_logs(
                reference_log,
                candidate_log,
            )
            trace = _compare_os_trace(
                reference_log,
                candidate_log,
                protocol or _case_protocol(candidate_path),
                semantic_timeout_ms,
            )
            cases.append(
                {
                    "case": case_name,
                    "pair": pair_name,
                    "report": report,
                    "trace": trace,
                }
            )
    if not cases:
        raise ValueError("没有可比较的操作系统事件日志")
    return {
        "reference_pair": reference_pair,
        "cases": cases,
        "mismatch_count": sum(
            1
            for item in cases
            if not item["report"].is_match
            or (item["trace"] is not None and not item["trace"].is_match)
        ),
    }


def format_os_diff_report(report: dict) -> list[str]:
    """把跨操作系统协议轨迹与响应流程比较结果格式化为终端行."""
    reference = report["reference_pair"]
    lines: list[str] = []
    for item in report["cases"]:
        case_name = item["case"]
        suffix = f" {case_name}" if case_name else ""
        lines.append(
            f"test-proto: os-diff {reference} -> {item['pair']}{suffix}"
        )
        trace = item["trace"]
        if trace is not None:
            lines.extend(
                f"test-proto: os-diff trace {mismatch.rule} "
                f"{mismatch.direction} #{mismatch.index}: "
                f"expected={mismatch.expected} actual={mismatch.actual}"
                for mismatch in trace.mismatches
            )
    if report["mismatch_count"]:
        lines.append(
            f"test-proto: os-diff mismatches={report['mismatch_count']}"
        )
    return lines


__all__ = [
    "compare_os_outputs",
    "differential_mismatch_count",
    "differential_summary",
    "format_os_diff_report",
    "read_differential",
    "write_differential_report",
]
