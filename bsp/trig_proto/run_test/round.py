# SPDX-LICENSE-IDENTIFIER: MIT
"""单轮测试执行、摘要与差异报告写出."""

from __future__ import annotations

from collections.abc import Callable
import json
from pathlib import Path
import shutil
import sys

from bsp.trig_proto.artifacts import RoundArtifacts
from bsp.trig_proto.consts import DIFF_PRINT_LIMIT, RESULT_DIR, ROLES
from bsp.trig_proto.report import (
    analyze_output,
    analyze_round_outcome,
    differential_summary,
    format_report,
    write_differential_report,
)
from bsp.trig_proto.rounds import write_seed_sequence
from bsp.trig_proto.run_test.reporting import (
    exit_code,
    format_broker_metrics,
    warn,
)
from bsp.trig_proto.session import RunSession
from bsp.trig_proto.types import RunConfig, RunResult
from bsp.trig_proto.worker_pool import EndpointWorkerPool
from pyremu.proto_diff.fuzz.seed_sequence import SeedFrames
from pyremu.utils.file_ops import copy_file_prefix, write_text_atomic


class RoundExecutor:
    """单轮测试的执行、摘要与差异报告写出."""

    def __init__(self, config: RunConfig) -> None:
        self.config = config
        self.last_result: RunResult | None = None

    def run_round_guarded(
        self,
        round_index: int = 0,
        is_start_round: bool = False,
        on_sequence: Callable[[SeedFrames], None] | None = None,
        worker_pool: EndpointWorkerPool | None = None,
    ) -> int:
        config = self.config
        is_full_scan = worker_pool is None and config.fuzz.verify_seed is None
        with RoundArtifacts(config, is_full_scan=is_full_scan):
            config.paths.output.mkdir(parents=True, exist_ok=True)
            self.prepare_round(round_index, is_start_round)
            return self.run_round(
                on_sequence=on_sequence,
                worker_pool=worker_pool,
            )

    def prepare_round(
        self,
        round_index: int,
        is_start_round: bool,
    ) -> None:
        config = self.config
        if is_start_round and config.transport.policy is not None:
            config.transport.policy.start_round()
        if round_index > 0:
            print(
                f"test-proto: 第 {round_index}/{config.fuzz.rounds} 轮",
                flush=True,
            )

    def run_round(
        self,
        on_sequence: Callable[[SeedFrames], None] | None = None,
        worker_pool: EndpointWorkerPool | None = None,
    ) -> int:
        """运行一轮传输测试并写出摘要与差异报告."""
        config = self.config
        if config.is_verbose:
            print(
                f"test-proto: 启动 {config.transport.protocol} 端点, "
                f"运行上限 {config.timeouts.timeout_s:.0f} 秒",
                flush=True,
            )
        self.last_result = None
        session = RunSession(config, worker_pool=worker_pool)
        try:
            result = session.run()
        except RuntimeError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        self.last_result = result
        captured = tuple(session.broker.captured_sequence())
        if on_sequence is not None:
            on_sequence(captured)
        summary = result.to_json()
        # 运行期间输出目录可能被外部清理; 写入摘要前重新建立.
        config.paths.output.mkdir(parents=True, exist_ok=True)
        if config.fuzz.reference_log is not None:
            timeout_s = config.timeouts.semantic_timeout_s
            semantic_timeout_ms = (
                int(timeout_s * 1000) if timeout_s > 0 else None
            )
            differential = write_differential_report(
                config.paths.output,
                config.fuzz.reference_log,
                config.transport.protocol,
                semantic_timeout_ms,
            )
            summary["differential"] = differential_summary(differential)
        write_text_atomic(
            config.paths.output / "summary.json",
            json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
        )
        if config.fuzz.fuzz_time_s <= 0:
            write_seed_sequence(
                config,
                captured,
                summary.get("differential"),
            )
        if result.timed_out and config.fuzz.fuzz_time_s <= 0:
            self._warn_timeout(result)
        if config.is_verbose:
            print(json.dumps(summary, ensure_ascii=False, indent=2))
        elif config.fuzz.fuzz_time_s <= 0:
            print(
                format_broker_metrics(summary["broker_metrics"]),
                flush=True,
            )
        if config.fuzz.fuzz_time_s <= 0:
            self._write_output_report(result)
        return exit_code(result)

    def _warn_timeout(self, result: RunResult) -> None:
        config = self.config
        layer_limits = {
            "ready": config.timeouts.ready_timeout_s,
            "idle": config.timeouts.idle_timeout_s,
            "total": config.timeouts.timeout_s,
        }
        limit = layer_limits.get(
            result.timeout_layer, config.timeouts.timeout_s
        )
        transport = config.transport
        warn(
            f"test-proto 运行超时: 阶段 {result.timeout_layer}, "
            f"协议 {transport.protocol}, "
            f"{transport.payload_bytes} 字节, "
            f"命中该阶段上限 {limit:g} 秒, "
            f"总运行 {result.duration_ms / 1000:.1f} 秒"
        )

    def trim_result_images(self, output_dir: Path) -> None:
        """把结果文件截断到 payload_bytes 字节."""
        length = self.config.transport.payload_bytes
        for role in ROLES:
            path = output_dir / RESULT_DIR / f"{role}.bin"
            if path.is_file():
                copy_file_prefix(path, path, length)

    def _write_output_report(self, result: RunResult) -> None:
        config = self.config
        report = analyze_output(config.paths.output)
        lines = format_report(report)
        limit = 1 + DIFF_PRINT_LIMIT
        for line in lines[:limit]:
            print(line, flush=True)
        if len(lines) > limit:
            print(
                f"test-proto: 其余 {len(lines) - limit} 条差异未打印",
                flush=True,
            )
        self.trim_result_images(config.paths.output)
        if config.fuzz.rounds == 1 and result.is_success:
            outcome = analyze_round_outcome(
                config.paths.output,
                coverage=result.coverage.block_coverage,
            )
            if not outcome.has_change:
                shutil.rmtree(config.paths.output, ignore_errors=True)


__all__ = ["RoundExecutor"]
