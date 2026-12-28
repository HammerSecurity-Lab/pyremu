# SPDX-LICENSE-IDENTIFIER: MIT
"""轮次结果的闭包登记、保留策略与种子导出."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import shutil

from bsp.trig_proto.consts import CRASH_OUTPUT_DIR, SCRATCH_ROUND
from bsp.trig_proto.report import ClosureRecord, RoundOutcome
from bsp.trig_proto.types import RunConfig
from pyremu.proto_diff.fuzz.policy.source import policy_summary
from pyremu.proto_diff.fuzz.seed_sequence import SeedFrames
from pyremu.utils.file_ops import write_text_atomic

RoundPayload = tuple[str | None, dict | None]


def _unique_directory(parent: Path, name: str) -> Path:
    candidate = parent / name
    index = 1
    while candidate.exists():
        candidate = parent / f"{name}-{index}"
        index += 1
    return candidate


def _replace_path_prefix(value, old: str, new: str):
    if isinstance(value, str):
        return value.replace(old, new)
    if isinstance(value, dict):
        return {
            key: _replace_path_prefix(item, old, new)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_replace_path_prefix(item, old, new) for item in value]
    return value


def _relocate_round_output(scratch: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(scratch), str(destination))
    summary_path = destination / "summary.json"
    if not summary_path.is_file():
        return
    data = json.loads(summary_path.read_text(encoding="utf-8"))
    data = _replace_path_prefix(
        data,
        str(scratch),
        str(destination),
    )
    write_text_atomic(
        summary_path,
        json.dumps(data, ensure_ascii=False, indent=2) + "\n",
    )


@dataclass(frozen=True, slots=True)
class RoundSummary:
    """一轮或多轮运行的汇总信息."""

    rounds_run: int
    closure: dict[str, ClosureRecord]
    retained: list[dict]
    timings: dict = field(default_factory=dict)
    metrics: dict = field(default_factory=dict)


def write_round_summary(
    config: RunConfig,
    kind: str,
    summary: RoundSummary,
) -> None:
    config.paths.output.mkdir(parents=True, exist_ok=True)
    payload = {
        "kind": kind,
        "rounds_run": summary.rounds_run,
        "closure": [record.to_json() for record in summary.closure.values()],
        "retained_rounds": summary.retained,
        "timings": summary.timings,
        "metrics": summary.metrics,
    }
    write_text_atomic(
        config.paths.output / "rounds-summary.json",
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
    )


def record_closure(
    closure: dict[str, ClosureRecord],
    outcome: RoundOutcome,
    round_index: int,
) -> bool:
    if not outcome.has_change:
        return False
    record = closure.get(outcome.signature)
    if record is None:
        closure[outcome.signature] = ClosureRecord(
            signature=outcome.signature,
            status=outcome.status,
            protocol=outcome.protocol,
            differential=outcome.semantic.brief,
            first_round=round_index,
        )
        return True
    record.count += 1
    return False


def _retain_round_output(
    config: RunConfig,
    scratch: Path,
    outcome: RoundOutcome,
    round_index: int,
    signature: str,
) -> RoundPayload:
    if outcome.is_crashed:
        kind = "crash"
        parent = config.paths.output / CRASH_OUTPUT_DIR
    elif outcome.difference_count > 0:
        kind = "difference"
        parent = config.paths.output
    elif outcome.has_protocol_anomaly():
        kind = "semantic"
        parent = config.paths.output
    else:
        return None, None
    name = f"round-{round_index:06d}-{signature[:8]}"
    destination = _unique_directory(parent, name)
    _relocate_round_output(scratch, destination)
    relative = destination.relative_to(config.paths.output)
    record = {
        "round": round_index,
        "path": relative.as_posix(),
        "kind": kind,
        "signature": signature,
        "status": outcome.status,
        "protocol": outcome.protocol,
        "differential": outcome.semantic.brief,
    }
    return relative.as_posix(), record


def finish_round(
    config: RunConfig,
    scratch: Path,
    outcome: RoundOutcome,
    round_index: int,
    is_new_change: bool,
) -> RoundPayload:
    if not is_new_change:
        shutil.rmtree(scratch, ignore_errors=True)
        return None, None
    retained_path, record = _retain_round_output(
        config,
        scratch,
        outcome,
        round_index,
        outcome.signature,
    )
    if record is None:
        shutil.rmtree(scratch, ignore_errors=True)
    return retained_path, record


def round_result_line(
    config: RunConfig,
    round_index: int,
    outcome: RoundOutcome,
) -> str:
    payload = config.transport
    parts: list[str] = []
    for role in ("tx", "rx"):
        item = outcome.coverage.kernel.get(role)
        if not isinstance(item, dict):
            continue
        ratio = item.get("coverage_ratio")
        if isinstance(ratio, (int, float)):
            parts.append(f"{ratio * 100:e}%")
    kernel = f", kern_cov(tx,rx): {','.join(parts)}" if parts else ""
    return (
        f"test-proto<{payload.payload_bytes},{payload.chunk_size}>"
        f"#{round_index}, "
        f"upd(status,sig): {outcome.status}-{outcome.signature}{kernel}"
    )


def write_seed_sequence(
    config: RunConfig,
    sequence: SeedFrames,
    diff_brief: dict | None = None,
) -> None:
    if not sequence:
        return
    policy = config.transport.policy
    payload = {
        "frames": [item.to_json() for item in sequence],
        "protocol": config.transport.protocol,
        "payload_bytes": config.transport.payload_bytes,
        "chunk_size": config.transport.chunk_size,
        "target_protocol": config.fuzz.target_protocol,
        "is_reliable_dependencies": config.fuzz.is_reliable_dependencies,
        "seed": policy.seed if policy is not None else 0,
        "policy": policy_summary(policy),
    }
    if config.fuzz.reference_log is not None:
        payload["reference_log"] = str(config.fuzz.reference_log)
    if diff_brief is not None:
        payload["differential"] = diff_brief
    write_text_atomic(
        config.paths.output / "seed-sequence.json",
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
    )


__all__ = [
    "RoundSummary",
    "SCRATCH_ROUND",
    "finish_round",
    "record_closure",
    "round_result_line",
    "write_round_summary",
    "write_seed_sequence",
]
