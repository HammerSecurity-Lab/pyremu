# SPDX-LICENSE-IDENTIFIER: MIT
"""限时模糊测试的运行状态与轮次调度."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import shutil
import time

from bsp.trig_proto.report import (
    analyze_round_outcome,
    read_round_mutations,
    RoundOutcome,
)
from bsp.trig_proto.rounds import (
    finish_round,
    record_closure,
    round_result_line,
    RoundSummary,
    SCRATCH_ROUND,
    write_round_summary,
    write_seed_sequence,
)
from bsp.trig_proto.run_test.round import RoundExecutor
from bsp.trig_proto.run_test.timing import (
    accumulate_timings,
    timing_summary,
)
from bsp.trig_proto.types import RunConfig
from bsp.trig_proto.worker_pool import EndpointWorkerPool
from pyremu.proto_diff.fuzz.attribution import CoverageAttributor
from pyremu.proto_diff.fuzz.seed_sequence import SeedFrames, SeedSequence
from pyremu.utils.file_ops import copy_file_prefix


class TimedFuzzRunner(RoundExecutor):
    """限时模糊测试的运行状态与轮次调度."""

    def __init__(self, config: RunConfig) -> None:
        super().__init__(config)
        self.closure: dict[str, dict] = {}
        self.retained: list[dict] = []
        self.attributor = CoverageAttributor()
        self.captured: list[SeedFrames] = []
        self.timing_totals: dict[str, float] = {}
        self.metrics = {
            "timeouts": 0,
            "idle_timeouts": 0,
            "total_timeouts": 0,
            "endpoint_failures": 0,
            "changed_rounds": 0,
        }
        self.round_index = 0
        self.exit_code = 0
        self.worker_pool = EndpointWorkerPool(config)
        self._result_paths = (
            self.worker_pool.result_images
            if self.worker_pool.is_usable
            else None
        )
        self.deadline = time.monotonic() + config.fuzz.fuzz_time_s

    def run(self) -> int:
        try:
            self._run_loop()
        finally:
            self.worker_pool.close()
        summary = timing_summary(
            self.timing_totals,
            self.round_index,
        )
        write_round_summary(
            self.config,
            "fuzz",
            RoundSummary(
                rounds_run=self.round_index,
                closure=self.closure,
                retained=self.retained,
                timings=summary,
                metrics=self._efficiency_metrics(),
            ),
        )
        self.attributor.write_json(
            self.config.paths.output / "coverage-attribution.json"
        )
        avg_total = summary["avg_ms"].get("round_ms", 0.0)
        print(
            f"test-proto: fuzz finished, rounds={self.round_index}, "
            f"retained={len(self.retained)}, closure={len(self.closure)}, "
            f"avg_total_ms={avg_total:.1f}",
            flush=True,
        )
        return self.exit_code

    def _run_loop(self) -> None:
        while True:
            if self.round_index > 0 and time.monotonic() >= self.deadline:
                return
            self.round_index += 1
            code = self._run_round()
            if code is None:
                self.exit_code = 1
                return
            if code != 0:
                self.exit_code = code

    def _run_round(self) -> int | None:
        config = self.config
        scratch = config.paths.output / SCRATCH_ROUND
        shutil.rmtree(scratch, ignore_errors=True)
        round_config = replace(
            config,
            paths=replace(config.paths, output=scratch),
        )
        self.captured.clear()
        started = time.monotonic()
        executor = RoundExecutor(round_config)
        code = executor.run_round_guarded(
            is_start_round=True,
            on_sequence=self.captured.append,
            worker_pool=self.worker_pool,
        )
        self.timing_totals["round_ms"] = (
            self.timing_totals.get("round_ms", 0.0)
            + (time.monotonic() - started) * 1000.0
        )
        if code == 1 and not (scratch / "summary.json").exists():
            shutil.rmtree(scratch, ignore_errors=True)
            return None
        result = executor.last_result
        block_coverage = (
            None if result is None else result.coverage.block_coverage
        )
        outcome = analyze_round_outcome(
            scratch,
            result_paths=self._result_paths,
            coverage=block_coverage,
        )
        if block_coverage is None:
            outcome = replace(
                outcome,
                coverage=replace(
                    outcome.coverage,
                    update=config.filter_update(outcome.coverage.update),
                ),
            )
        self._record_metrics(outcome)
        coverage = outcome.coverage.update
        mutations = ()
        if coverage.blocks or coverage.transitions:
            if result is not None:
                mutations = result.broker.mutations
            else:
                mutations = read_round_mutations(
                    scratch / "broker.jsonl.gz"
                )
        self.attributor.observe(
            self.round_index,
            coverage,
            mutations,
            self.config.transport.policy,
        )
        accumulate_timings(self.timing_totals, outcome.timings)
        is_new_change = record_closure(
            self.closure,
            outcome,
            self.round_index,
        )
        self.config.on_block_coverage(outcome.coverage.update)
        self.config.on_round_outcome(is_new_change)
        self.trim_result_images(scratch)
        if self._should_save_artifacts(outcome, is_new_change):
            if self._needs_result_images(outcome):
                self._copy_result_images(scratch)
            if self.captured:
                write_seed_sequence(
                    round_config,
                    self.captured[-1],
                    outcome.semantic.brief,
                )
        self._finish_round(config, scratch, outcome, is_new_change)
        if is_new_change and outcome.has_reportable_change():
            print(
                round_result_line(config, self.round_index, outcome),
                flush=True,
            )
        return code

    def _record_metrics(self, outcome: RoundOutcome) -> None:
        if outcome.timed_out:
            self.metrics["timeouts"] += 1
            layer = outcome.timeout_layer
            if layer == "idle":
                self.metrics["idle_timeouts"] += 1
            elif layer == "total":
                self.metrics["total_timeouts"] += 1
        elif not outcome.is_success and not outcome.is_crashed:
            self.metrics["endpoint_failures"] += 1
        if outcome.has_change:
            self.metrics["changed_rounds"] += 1

    def _efficiency_metrics(self) -> dict:
        return {
            **self.metrics,
            "new_blocks": self.attributor.covered_block_count,
            "new_transitions": self.attributor.covered_transition_count,
            "attributed_rounds": len(self.attributor.entries),
        }

    @staticmethod
    def _should_save_artifacts(
        outcome: RoundOutcome,
        is_new_change: bool,
    ) -> bool:
        return is_new_change and (
            outcome.is_crashed
            or outcome.difference_count > 0
            or outcome.has_protocol_anomaly()
        )

    @staticmethod
    def _needs_result_images(outcome: RoundOutcome) -> bool:
        return bool(
            outcome.is_crashed or outcome.difference_count > 0
        )

    def _copy_result_images(self, scratch: Path) -> None:
        if self._result_paths is None:
            return
        destination = scratch / "results"
        destination.mkdir(parents=True, exist_ok=True)
        length = self.config.transport.payload_bytes
        for role, source in self._result_paths.items():
            copy_file_prefix(source, destination / f"{role}.bin", length)

    def _finish_round(
        self,
        config: RunConfig,
        scratch: Path,
        outcome: RoundOutcome,
        is_new_change: bool,
    ) -> None:
        _, record = finish_round(
            config,
            scratch,
            outcome,
            self.round_index,
            is_new_change,
        )
        if record is None:
            return
        self.retained.append(record)
        if self.captured:
            self.config.add_sequence(SeedSequence(self.captured[-1]))


__all__ = ["TimedFuzzRunner"]
