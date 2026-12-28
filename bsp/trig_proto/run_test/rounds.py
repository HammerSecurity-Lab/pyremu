# SPDX-LICENSE-IDENTIFIER: MIT
"""固定轮数测试的执行与轮次保留."""

from __future__ import annotations

from dataclasses import replace
import shutil

from bsp.trig_proto.report import (
    analyze_round_outcome,
    read_round_mutations,
)
from bsp.trig_proto.rounds import (
    finish_round,
    record_closure,
    RoundSummary,
    SCRATCH_ROUND,
    write_round_summary,
)
from bsp.trig_proto.run_test.round import RoundExecutor
from pyremu.proto_diff.fuzz.attribution import CoverageAttributor


class RoundsRunner(RoundExecutor):
    """固定轮数测试的执行与轮次保留."""

    def run(self) -> int:
        exit_code = 0
        closure: dict[str, dict] = {}
        retained: list[dict] = []
        attributor = CoverageAttributor()
        for round_index in range(1, self.config.fuzz.rounds + 1):
            code = self._run_round(
                round_index,
                closure,
                retained,
                attributor,
            )
            if code != 0:
                exit_code = code
        write_round_summary(
            self.config,
            "rounds",
            RoundSummary(
                rounds_run=self.config.fuzz.rounds,
                closure=closure,
                retained=retained,
            ),
        )
        attributor.write_json(
            self.config.paths.output / "coverage-attribution.json"
        )
        return exit_code

    def _run_round(
        self,
        round_index: int,
        closure: dict[str, dict],
        retained: list[dict],
        attributor: CoverageAttributor,
    ) -> int:
        config = self.config
        scratch = config.paths.output / SCRATCH_ROUND
        shutil.rmtree(scratch, ignore_errors=True)
        round_config = replace(
            config,
            paths=replace(config.paths, output=scratch),
        )
        executor = RoundExecutor(round_config)
        code = executor.run_round_guarded(
            round_index=round_index,
            is_start_round=True,
        )
        if code == 1 and not (scratch / "summary.json").exists():
            shutil.rmtree(scratch, ignore_errors=True)
            return code
        result = executor.last_result
        block_coverage = (
            None if result is None else result.coverage.block_coverage
        )
        outcome = analyze_round_outcome(
            scratch,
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
        coverage = outcome.coverage.update
        mutations = ()
        if coverage.blocks or coverage.transitions:
            if result is not None:
                mutations = result.broker.mutations
            else:
                mutations = read_round_mutations(
                    scratch / "broker.jsonl.gz"
                )
        attributor.observe(
            round_index,
            coverage,
            mutations,
            self.config.transport.policy,
        )
        is_new_change = record_closure(closure, outcome, round_index)
        self.config.on_block_coverage(outcome.coverage.update)
        self.config.on_round_outcome(is_new_change)
        self.trim_result_images(scratch)
        _, record = finish_round(
            config,
            scratch,
            outcome,
            round_index,
            is_new_change,
        )
        if record is not None:
            retained.append(record)
        return code


__all__ = ["RoundsRunner"]
