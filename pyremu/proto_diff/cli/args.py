# SPDX-LICENSE-IDENTIFIER: MIT
"""proto_diff 命令行参数解析."""

from __future__ import annotations

import argparse
from pathlib import Path

from pyremu.cli import add_log_level, build_parser
from pyremu.proto_diff.protocols.registry import FRAME_CHOICES


def build_arg_parser() -> argparse.ArgumentParser:
    """构建 proto_diff 命令行解析器."""
    parser = build_parser(description="网络协议栈差分检查")
    subparsers = parser.add_subparsers(dest="command", required=True)

    dump = subparsers.add_parser("dump", help="把事件日志转为可读文本")
    dump.add_argument("log", type=Path)

    compare = subparsers.add_parser("compare", help="比较两份事件日志")
    compare.add_argument("--a", type=Path, required=True)
    compare.add_argument("--b", type=Path, required=True)
    compare.add_argument(
        "--profile",
        choices=("semantic", "strict"),
        default="semantic",
    )
    compare.add_argument(
        "--frame",
        choices=FRAME_CHOICES,
        default="eth",
    )
    compare.add_argument("--json", action="store_true")
    compare.add_argument(
        "--semantic-feedback",
        action="store_true",
        help="在轨迹比较中加入请求应答语义反馈",
    )

    response_diff = subparsers.add_parser(
        "response-diff",
        help="比较两份事件日志的响应流程与结果",
    )
    response_diff.add_argument("--a", type=Path, required=True)
    response_diff.add_argument("--b", type=Path, required=True)

    broker = subparsers.add_parser("broker", help="启动帧级中间人")
    broker.add_argument("--socket", type=Path, required=True)
    broker.add_argument("--schedule", type=Path)
    broker.add_argument("--log", type=Path)
    broker.add_argument("--capture", default="meta")
    broker.add_argument("--variant", default="")
    broker.add_argument("--profile", default="semantic")
    broker.add_argument("--run-id", default="")
    broker.add_argument("--frame", choices=FRAME_CHOICES, default="eth")
    broker.add_argument(
        "--semantic-feedback",
        action="store_true",
        help="按协议语义反馈判定应答",
    )
    add_log_level(broker)

    endpoint = subparsers.add_parser("endpoint", help="启动最小端点")
    endpoint.add_argument("--socket", type=Path, required=True)
    endpoint.add_argument("--send-hex", action="append", default=[])
    endpoint.add_argument("--echo", action="store_true")
    endpoint.add_argument("--count", type=int, default=0)
    endpoint.add_argument("--timeout", type=float, default=2.0)
    return parser


__all__ = ["build_arg_parser"]
