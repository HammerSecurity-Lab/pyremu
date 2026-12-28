# SPDX-LICENSE-IDENTIFIER: MIT
"""协议栈端到端传输测试入口与轮次执行器."""

from __future__ import annotations

from bsp.trig_proto.args import build_run_config
from bsp.trig_proto.run_test.cli import main
from bsp.trig_proto.run_test.dispatch import TestRunner
from bsp.trig_proto.run_test.fuzz import TimedFuzzRunner
from bsp.trig_proto.run_test.round import RoundExecutor
from bsp.trig_proto.run_test.rounds import RoundsRunner
from bsp.trig_proto.run_test.timing import accumulate_timings, timing_summary
from bsp.trig_proto.run_test.verify import VerifyRunner

__all__ = [
    "RoundExecutor",
    "RoundsRunner",
    "TestRunner",
    "TimedFuzzRunner",
    "VerifyRunner",
    "accumulate_timings",
    "build_run_config",
    "main",
    "timing_summary",
]
