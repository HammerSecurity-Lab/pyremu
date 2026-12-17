# SPDX-LICENSE-IDENTIFIER: MIT
"""proto_diff 命令行入口: 转储日志、差分比较、启动 Broker 与最小端点."""

from __future__ import annotations

from pyremu.proto_diff.cli.args import build_arg_parser
from pyremu.proto_diff.cli.dispatch import DispatchOps


def main(argv: list[str] | None = None) -> int:
    """解析命令行并交由 DispatchOps 分发."""
    args = build_arg_parser().parse_args(argv)
    return DispatchOps(args).dispatch()


__all__ = ["main"]
