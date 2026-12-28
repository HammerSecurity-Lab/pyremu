# SPDX-LICENSE-IDENTIFIER: MIT
"""test-proto 运行期的告警、退出码与 Broker 指标格式化."""

from __future__ import annotations

import os
import sys

import yaml

from bsp.trig_proto.consts import ANSI_RESET, ANSI_WARN
from bsp.trig_proto.types import RunResult

_FRAME_VECTOR_FIELDS = ("frames_in", "bytes_in", "frames_out", "bytes_out")
_LATENCY_VECTOR_FIELDS = (
    "count",
    "min_ms",
    "max_ms",
    "avg_ms",
    "p50_ms",
    "p95_ms",
)


def warn(message: str) -> None:
    """以警戒色输出运行提示; 非终端或设置了 NO_COLOR 时不带颜色."""
    if sys.stdout.isatty() and not os.environ.get("NO_COLOR"):
        print(f"{ANSI_WARN}{message}{ANSI_RESET}", flush=True)
    else:
        print(message, flush=True)


def exit_code(result: RunResult) -> int:
    """成功或超时按正常结束处理, 其余失败返回 1."""
    return 0 if result.is_success or result.timed_out else 1


def format_broker_metrics(metrics: dict) -> str:
    """按统计向量输出 Broker 指标, 其余字段使用紧凑 YAML."""
    frame_values = ",".join(
        str(metrics.get(field, 0)) for field in _FRAME_VECTOR_FIELDS
    )
    latency = metrics.get("latency")
    if not isinstance(latency, dict):
        latency = {}
    latency_values = ",".join(
        str(latency.get(field, 0)) for field in _LATENCY_VECTOR_FIELDS
    )
    rest = {
        key: value
        for key, value in metrics.items()
        if key not in _FRAME_VECTOR_FIELDS
        and key not in ("latency", "corrupt_positions")
    }
    lines = [
        "test-proto: broker_metrics:",
        f"  frames(in,bytes,out,bytes): {frame_values}",
        f"  latency_ms(cnt,min,max,avg,p50,p95): {latency_values}",
    ]
    if rest:
        text = yaml.safe_dump(
            rest,
            sort_keys=False,
            allow_unicode=True,
            default_flow_style=None,
        ).rstrip()
        lines.extend("  " + line for line in text.splitlines())
    return "\n".join(lines)


__all__ = ["exit_code", "format_broker_metrics", "warn"]
