# SPDX-LICENSE-IDENTIFIER: MIT
"""协议栈端到端传输测试的命令行入口."""

from __future__ import annotations

import sys
from time import strftime

from bsp.trig_proto.args import build_run_config
from bsp.trig_proto.errors import UnsupportedDeploymentError
from bsp.trig_proto.run_test.dispatch import TestRunner


def main(argv: list[str] | None = None) -> int:
    try:
        config = build_run_config(argv)
        try:
            config.deployment.validate(config.transport.protocol)
        except UnsupportedDeploymentError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        missing = config.deployment.missing_inputs()
        if missing:
            print("缺少测试输入:\n  " + "\n  ".join(missing), file=sys.stderr)
            return 2
        if config.is_snapshot_only:
            return TestRunner(config).run_snapshot_prepare()
        timestamp = strftime("%Y-%m-%d %H:%M:%S")
        print(
            f"{timestamp} test-proto: 开始测试 {config.transport.protocol}",
            flush=True,
        )
        return TestRunner(config).run_after_start()
    except KeyboardInterrupt:
        print("测试已中断", file=sys.stderr)
        return 130


__all__ = ["main"]
