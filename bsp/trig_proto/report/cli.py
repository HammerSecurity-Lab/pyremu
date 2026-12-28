# SPDX-LICENSE-IDENTIFIER: MIT
"""离线比较报告与跨操作系统差分检查的命令行入口."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

from bsp.trig_proto.report.differential import (
    compare_os_outputs,
    format_os_diff_report,
)
from bsp.trig_proto.report.output import analyze_output, format_report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="离线比较协议测试结果")
    parser.add_argument("output", type=Path, help="测试输出目录或输出根目录")
    parser.add_argument(
        "--os-diff",
        action="store_true",
        help="比较输出根目录下各操作系统组合的协议轨迹与响应流程",
    )
    parser.add_argument(
        "--reference",
        default="linux-linux",
        help="操作系统差分检查的参考组合, 格式为 发送端-接收端",
    )
    args = parser.parse_args(argv)
    if args.os_diff:
        try:
            report = compare_os_outputs(args.output, args.reference)
        except ValueError as exc:
            print(f"test-proto: {exc}", file=sys.stderr)
            return 2
        for line in format_os_diff_report(report):
            print(line)
        return 0 if report["mismatch_count"] == 0 else 1
    for line in format_report(analyze_output(args.output)):
        print(line)
    return 0


__all__ = ["main"]
