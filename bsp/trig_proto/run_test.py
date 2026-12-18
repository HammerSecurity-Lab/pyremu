#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""协议栈端到端传输测试的命令行入口.

发送端与接收端各自给出操作系统与引导映像; 组合是否可用由 Deployment 判定.
Broker 与端点进程的运行期由 :mod:`bsp.trig_proto.session` 承担, 本模块只
解析参数、检查输入并写出摘要.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
import json
import os
from pathlib import Path
import shutil
import sys
import time
from time import strftime

import yaml

from bsp.trig_proto.args import build_run_config
from bsp.trig_proto.artifacts import RoundArtifacts
from bsp.trig_proto.consts import (
    ANSI_RESET,
    ANSI_WARN,
    DIFF_PRINT_LIMIT,
)
from bsp.trig_proto.errors import UnsupportedDeploymentError
from bsp.trig_proto.prepare import prepare_snapshots
from bsp.trig_proto.report import (
    analyze_output,
    analyze_round_outcome,
    format_report,
    write_report,
)
from bsp.trig_proto.rounds import (
    finish_round,
    record_closure,
    round_result_line,
    SCRATCH_ROUND,
    write_round_summary,
    write_seed_sequence,
)
from bsp.trig_proto.session import RunSession
from bsp.trig_proto.types import RunConfig, RunResult
from bsp.trig_proto.worker_pool import EndpointWorkerPool
from pyremu.proto_diff.fuzz.policy import PolicySource
from pyremu.proto_diff.fuzz.seed_sequence import SeedFrame, SeedSequence
from pyremu.utils.file_ops import write_text_atomic

_FRAME_VECTOR_FIELDS = ("frames_in", "bytes_in", "frames_out", "bytes_out")
_LATENCY_VECTOR_FIELDS = (
    "count",
    "min_ms",
    "max_ms",
    "avg_ms",
    "p50_ms",
    "p95_ms",
)


def _warn(message: str) -> None:
    """以警戒色输出运行提示; 非终端或设置了 NO_COLOR 时不带颜色."""
    if sys.stdout.isatty() and not os.environ.get("NO_COLOR"):
        print(f"{ANSI_WARN}{message}{ANSI_RESET}", flush=True)
    else:
        print(message, flush=True)


def _exit_code(result: RunResult) -> int:
    """成功或超时按正常结束处理, 其余失败返回 1."""
    return 0 if result.is_success or result.timed_out else 1


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except KeyboardInterrupt:
        print("测试已中断", file=sys.stderr)
        return 130


def _main(argv: list[str] | None = None) -> int:
    config = build_run_config(argv)
    try:
        config.deployment.validate()
    except UnsupportedDeploymentError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    missing = config.deployment.missing_inputs()
    if missing:
        print("缺少测试输入:\n  " + "\n  ".join(missing), file=sys.stderr)
        return 2
    if config.is_snapshot_only:
        return _run_snapshot_prepare(config)
    timestamp = strftime("%Y-%m-%d %H:%M:%S")
    print(
        f"{timestamp} test-proto: 开始测试 {config.protocol}",
        flush=True,
    )
    if config.fuzz_time_s > 0:
        return _run_timed_fuzz(config)
    if config.rounds <= 1:
        return _run_round_guarded(config)
    return _run_rounds(config)


def _run_snapshot_prepare(config: RunConfig) -> int:
    with RoundArtifacts(config):
        return 0 if prepare_snapshots(config) else 1


def _run_rounds(config: RunConfig) -> int:
    exit_code = 0
    closure: dict[str, dict] = {}
    retained: list[dict] = []
    for round_index in range(1, config.rounds + 1):
        scratch = config.output / SCRATCH_ROUND
        shutil.rmtree(scratch, ignore_errors=True)
        round_config = replace(config, output=scratch)
        code = _run_round_guarded(
            round_config,
            round_index=round_index,
            is_start_round=True,
        )
        if code == 1 and not (scratch / "summary.json").exists():
            shutil.rmtree(scratch, ignore_errors=True)
            exit_code = code
            continue
        outcome = analyze_round_outcome(scratch)
        is_new_change = record_closure(
            closure,
            outcome,
            round_index,
        )
        _policy_block_coverage(config.policy, outcome["block_tokens"])
        _policy_round_outcome(config.policy, is_new_change)
        retained_path, record = finish_round(
            config,
            scratch,
            outcome,
            round_index,
            is_new_change,
        )
        if record is not None:
            retained.append(record)
        if code != 0:
            exit_code = code
    write_round_summary(
        config,
        "rounds",
        config.rounds,
        closure,
        retained,
    )
    return exit_code


def _policy_block_coverage(
    policy: PolicySource | None,
    tokens: tuple[str, ...],
) -> None:
    if policy is not None and tokens:
        policy.on_block_coverage(frozenset(tokens))


def _policy_round_outcome(
    policy: PolicySource | None,
    is_changed: bool,
) -> None:
    if policy is not None:
        policy.on_round_outcome(is_changed)


def _policy_add_sequence(
    policy: PolicySource | None,
    sequence: SeedSequence,
) -> None:
    if policy is not None:
        policy.add_sequence(sequence)


class TimedFuzzRunner:
    """限时模糊测试的运行状态与轮次调度."""

    def __init__(self, config: RunConfig) -> None:
        self.config = config
        self.closure: dict[str, dict] = {}
        self.retained: list[dict] = []
        self.captured: list[tuple[SeedFrame, ...]] = []
        self.round_index = 0
        self.exit_code = 0
        self.worker_pool = EndpointWorkerPool(config)
        self._result_paths = (
            self.worker_pool.result_images
            if self.worker_pool.is_usable
            else None
        )
        self.deadline = time.monotonic() + config.fuzz_time_s

    def run(self) -> int:
        try:
            self._run_loop()
        finally:
            self.worker_pool.close()
        write_round_summary(
            self.config,
            "fuzz",
            self.round_index,
            self.closure,
            self.retained,
        )
        print(
            f"test-proto: fuzz finished, rounds={self.round_index}, "
            f"retained={len(self.retained)}, closure={len(self.closure)}",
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
        scratch = config.output / SCRATCH_ROUND
        shutil.rmtree(scratch, ignore_errors=True)
        round_config = replace(config, output=scratch)
        self.captured.clear()
        code = _run_round_guarded(
            round_config,
            is_start_round=True,
            on_sequence=self.captured.append,
            worker_pool=self.worker_pool,
        )
        if code == 1 and not (scratch / "summary.json").exists():
            shutil.rmtree(scratch, ignore_errors=True)
            return None
        outcome = analyze_round_outcome(
            scratch,
            result_paths=self._result_paths,
        )
        is_new_change = record_closure(
            self.closure,
            outcome,
            self.round_index,
        )
        _policy_block_coverage(config.policy, outcome["block_tokens"])
        _policy_round_outcome(config.policy, is_new_change)
        if self._should_save_artifacts(outcome, is_new_change):
            self._copy_result_images(scratch)
            if self.captured:
                write_seed_sequence(round_config, self.captured[-1])
            write_report(
                analyze_output(scratch, result_paths=self._result_paths),
                scratch,
            )
        self._finish_round(config, scratch, outcome, is_new_change)
        if is_new_change:
            print(
                round_result_line(config, self.round_index, outcome),
                flush=True,
            )
        return code

    @staticmethod
    def _should_save_artifacts(
        outcome: dict,
        is_new_change: bool,
    ) -> bool:
        return is_new_change and (
            outcome["is_crashed"] or outcome["difference_count"] > 0
        )

    def _copy_result_images(self, scratch: Path) -> None:
        if self._result_paths is None:
            return
        destination = scratch / "results"
        destination.mkdir(parents=True, exist_ok=True)
        for role, source in self._result_paths.items():
            shutil.copyfile(source, destination / f"{role}.bin")

    def _finish_round(
        self,
        config: RunConfig,
        scratch: Path,
        outcome: dict,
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
            _policy_add_sequence(
                config.policy,
                SeedSequence(self.captured[-1]),
            )


def _run_timed_fuzz(config: RunConfig) -> int:
    """在时限内重复恢复快照运行并按离线结果驱动策略方向."""
    if config.bytes <= 0:
        print("test-proto: skip zero-length fuzz payload", flush=True)
        return 0
    return TimedFuzzRunner(config).run()


def _run_round_guarded(
    config: RunConfig,
    round_index: int = 0,
    *,
    is_start_round: bool = False,
    on_sequence: Callable[[tuple[SeedFrame, ...]], None] | None = None,
    worker_pool: EndpointWorkerPool | None = None,
) -> int:
    with RoundArtifacts(config):
        config.output.mkdir(parents=True, exist_ok=True)
        _prepare_round(
            config,
            round_index,
            is_start_round,
        )
        return _run_round(
            config,
            on_sequence=on_sequence,
            worker_pool=worker_pool,
        )


def _prepare_round(
    config: RunConfig,
    round_index: int,
    is_start_round: bool,
) -> None:
    if is_start_round and config.policy is not None:
        config.policy.start_round()
    if round_index > 0:
        print(
            f"test-proto: 第 {round_index}/{config.rounds} 轮",
            flush=True,
        )


def _run_round(
    config: RunConfig,
    on_sequence: Callable[[tuple[SeedFrame, ...]], None] | None = None,
    worker_pool: EndpointWorkerPool | None = None,
) -> int:
    """运行一轮传输测试并写出摘要与差异报告."""
    if config.is_verbose:
        print(
            f"test-proto: 启动 {config.protocol} 端点, "
            f"运行上限 {config.timeout_s:.0f} 秒",
            flush=True,
        )
    session = RunSession(config, worker_pool=worker_pool)
    try:
        result = session.run()
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if on_sequence is not None:
        on_sequence(tuple(session.broker.captured_sequence()))
    summary = result.to_json()
    # 运行期间输出目录可能被外部清理; 写入摘要前重新建立.
    config.output.mkdir(parents=True, exist_ok=True)
    write_text_atomic(
        config.output / "summary.json",
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
    )
    if config.fuzz_time_s <= 0:
        write_seed_sequence(
            config,
            session.broker.captured_sequence(),
        )
    if result.timed_out and config.fuzz_time_s <= 0:
        layer_limits = {
            "ready": config.ready_timeout_s,
            "idle": config.idle_timeout_s,
            "total": config.timeout_s,
        }
        limit = layer_limits.get(result.timeout_layer, config.timeout_s)
        _warn(
            f"test-proto 运行超时: 阶段 {result.timeout_layer}, "
            f"协议 {config.protocol}, {config.bytes} 字节, "
            f"命中该阶段上限 {limit:g} 秒, "
            f"总运行 {result.duration_ms / 1000:.1f} 秒"
        )
    if config.is_verbose:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    elif config.fuzz_time_s <= 0:
        print(_format_broker_metrics(summary["broker_metrics"]), flush=True)
    if config.fuzz_time_s <= 0:
        report = analyze_output(config.output)
        lines = format_report(report)
        diff_path = write_report(report, config.output)
        limit = 1 + DIFF_PRINT_LIMIT
        for line in lines[:limit]:
            print(line, flush=True)
        if diff_path is not None and len(lines) > limit:
            print(
                f"test-proto: 其余 {len(lines) - limit} 条差异已写入 "
                f"{diff_path}",
                flush=True,
            )
        if (
            config.rounds == 1
            and result.is_success
            and not report["differences"]
        ):
            shutil.rmtree(config.output, ignore_errors=True)
    return _exit_code(result)


def _format_broker_metrics(metrics: dict) -> str:
    """按统计向量输出 Broker 指标, 其余字段使用紧凑 YAML."""
    frame_values = ",".join(
        str(metrics.get(field, 0)) for field in _FRAME_VECTOR_FIELDS
    )
    latency = metrics.get("latency")
    if not isinstance(latency, dict):
        latency = {}
    latency_values = ",".join(
        str(latency.get(field, 0)) for field in _LATENCY_VECTOR_FIELDS
    )
    rest = {
        key: value
        for key, value in metrics.items()
        if key not in _FRAME_VECTOR_FIELDS
        and key not in ("latency", "corrupt_positions")
    }
    lines = [
        "test-proto: broker_metrics:",
        f"  frames(in,bytes,out,bytes): {frame_values}",
        f"  latency_ms(cnt,min,max,avg,p50,p95): {latency_values}",
    ]
    if rest:
        text = yaml.safe_dump(
            rest,
            sort_keys=False,
            allow_unicode=True,
            default_flow_style=None,
        ).rstrip()
        lines.extend("  " + line for line in text.splitlines())
    return "\n".join(lines)


if __name__ == "__main__":
    raise SystemExit(main())
