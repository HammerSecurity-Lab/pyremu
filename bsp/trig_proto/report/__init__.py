# SPDX-LICENSE-IDENTIFIER: MIT
"""协议测试离线报告: 载荷差异、覆盖统计、结果汇总与跨系统差分."""

from __future__ import annotations

from bsp.trig_proto.report.cli import main
from bsp.trig_proto.report.differential import (
    compare_os_outputs,
    differential_mismatch_count,
    differential_summary,
    format_os_diff_report,
    read_differential,
    write_differential_report,
)
from bsp.trig_proto.report.mutations import read_round_mutations
from bsp.trig_proto.report.outcome import (
    analyze_round_outcome,
    ClosureRecord,
    RoundOutcome,
)
from bsp.trig_proto.report.output import (
    analyze_output,
    analyze_output_from_logs,
    crash_info,
    format_range,
    format_report,
    resolve_result_paths,
    same_prefix,
)

__all__ = [
    "analyze_output",
    "analyze_output_from_logs",
    "analyze_round_outcome",
    "ClosureRecord",
    "compare_os_outputs",
    "crash_info",
    "differential_mismatch_count",
    "differential_summary",
    "format_os_diff_report",
    "format_range",
    "format_report",
    "RoundOutcome",
    "main",
    "read_differential",
    "read_round_mutations",
    "resolve_result_paths",
    "same_prefix",
    "write_differential_report",
]
