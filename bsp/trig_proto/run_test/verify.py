# SPDX-LICENSE-IDENTIFIER: MIT
"""按种子报文序列重复重放并核对崩溃签名."""

from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import shutil

from bsp.trig_proto.replay import SequenceReplayPolicy
from bsp.trig_proto.report import analyze_round_outcome, RoundOutcome
from bsp.trig_proto.run_test.round import RoundExecutor
from bsp.trig_proto.types import RunConfig
from bsp.trig_proto.worker_pool import EndpointWorkerPool
from pyremu.proto_diff.fuzz.seed_sequence import SeedSequence


class VerifyRunner(RoundExecutor):
    """按种子报文序列重复重放并核对崩溃签名."""

    def __init__(
        self,
        config: RunConfig,
        seed_path: Path,
        data: dict,
        sequence: SeedSequence,
    ) -> None:
        super().__init__(config)
        self.seed_path = seed_path
        self.expected_signature = data.get("signature")
        self.policy = SequenceReplayPolicy(sequence)
        self.repeats = max(config.fuzz.verify_repeats, 1)
        paths = replace(config.paths, corpus_dir=None)
        self.pool = EndpointWorkerPool(replace(config, paths=paths))
        self.result_paths = (
            self.pool.result_images if self.pool.is_usable else None
        )
        self.crashed_count = 0
        self.matched_count = 0
        self.records: list[dict] = []

    def run(self) -> int:
        try:
            for index in range(1, self.repeats + 1):
                self._run_repeat(index)
        finally:
            self.pool.close()
        self._write_summary()
        print(
            f"test-proto: verify finished, "
            f"crashed={self.crashed_count}/{self.repeats}, "
            f"matched={self.matched_count}/{self.repeats}",
            flush=True,
        )
        return 0 if self.matched_count == self.repeats else 1

    def _run_repeat(self, index: int) -> None:
        output = self.config.paths.output / f"verify-{index:03d}"
        shutil.rmtree(output, ignore_errors=True)
        round_config = self._round_config(output)
        executor = RoundExecutor(round_config)
        code = executor.run_round_guarded(
            is_start_round=True,
            worker_pool=self.pool if self.pool.is_usable else None,
        )
        if code == 1 and not (output / "summary.json").exists():
            print(
                f"test-proto: verify {index}/{self.repeats} 未生成摘要",
                flush=True,
            )
            return
        result = executor.last_result
        coverage = (
            None if result is None else result.coverage.block_coverage
        )
        outcome = analyze_round_outcome(
            output,
            result_paths=self.result_paths,
            coverage=coverage,
        )
        self._record(index, output, outcome)

    def _round_config(self, output: Path) -> RunConfig:
        paths = replace(
            self.config.paths,
            output=output,
            corpus_dir=None,
        )
        return replace(
            self.config,
            paths=paths,
            transport=replace(self.config.transport, policy=self.policy),
            fuzz=replace(self.config.fuzz, fuzz_time_s=0.0, rounds=1),
        )

    def _record(self, index: int, output: Path, outcome: RoundOutcome) -> None:
        is_crashed = outcome.is_crashed
        signature = outcome.signature
        is_matched = (
            self.expected_signature is None
            or signature == self.expected_signature
        )
        self.crashed_count += int(is_crashed)
        self.matched_count += int(is_crashed and is_matched)
        self.records.append(
            {
                "repeat": index,
                "output": output.name,
                "status": outcome.status,
                "crashed": is_crashed,
                "signature": signature,
                "matched": is_matched,
            }
        )
        print(
            f"test-proto: verify {index}/{self.repeats} "
            f"status={outcome.status} "
            f"crashed={is_crashed} "
            f"signature={signature} "
            f"matched={is_matched}",
            flush=True,
        )

    def _write_summary(self) -> None:
        self.config.paths.output.mkdir(parents=True, exist_ok=True)
        payload = {
            "seed": str(self.seed_path),
            "expected_signature": self.expected_signature,
            "repeats": self.repeats,
            "crashed": self.crashed_count,
            "matched": self.matched_count,
            "records": self.records,
        }
        (self.config.paths.output / "verify-summary.json").write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )


__all__ = ["VerifyRunner"]
