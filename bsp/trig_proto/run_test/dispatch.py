# SPDX-LICENSE-IDENTIFIER: MIT
"""test-proto 调用模式分派与会话验证."""

from __future__ import annotations

import json
import sys

from bsp.trig_proto.artifacts import RoundArtifacts
from bsp.trig_proto.prepare import prepare_snapshots
from bsp.trig_proto.run_test.fuzz import TimedFuzzRunner
from bsp.trig_proto.run_test.round import RoundExecutor
from bsp.trig_proto.run_test.rounds import RoundsRunner
from bsp.trig_proto.run_test.verify import VerifyRunner
from pyremu.proto_diff.fuzz.seed_sequence import SeedSequence


class TestRunner(RoundExecutor):
    """一次 test-proto 调用的模式分派与执行."""

    def run_after_start(self) -> int:
        config = self.config
        if config.fuzz.verify_seed is not None:
            return self.run_verify()
        if config.fuzz.fuzz_time_s > 0:
            return self.run_timed_fuzz()
        if config.fuzz.rounds <= 1:
            return self.run_round_guarded()
        return RoundsRunner(config).run()

    def run_verify(self) -> int:
        """按保存的种子报文序列重复重放, 检查崩溃是否稳定复现."""
        config = self.config
        seed_path = config.fuzz.verify_seed
        if seed_path is None:
            return 2
        raw = json.loads(seed_path.read_text(encoding="utf-8"))
        data = raw if isinstance(raw, dict) else {}
        frames = data.get("frames", ())
        sequence = SeedSequence.from_json({"frames": list(frames)})
        if not sequence:
            print(f"test-proto: 种子为空: {seed_path}", file=sys.stderr)
            return 2
        return VerifyRunner(config, seed_path, data, sequence).run()

    def run_snapshot_prepare(self) -> int:
        with RoundArtifacts(self.config):
            return 0 if prepare_snapshots(self.config) else 1

    def run_timed_fuzz(self) -> int:
        """在时限内重复恢复快照运行并按离线结果驱动策略方向."""
        config = self.config
        if config.transport.payload_bytes <= 0:
            print("test-proto: skip zero-length fuzz payload", flush=True)
            return 0
        return TimedFuzzRunner(config).run()


__all__ = ["TestRunner"]
