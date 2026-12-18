# SPDX-LICENSE-IDENTIFIER: MIT
"""轮次结果的闭包登记、保留策略与种子导出."""

from __future__ import annotations

import json
from pathlib import Path
import shutil

from bsp.trig_proto.consts import CRASH_OUTPUT_DIR, SCRATCH_ROUND
from bsp.trig_proto.types import RunConfig
from pyremu.proto_diff.fuzz.seed_sequence import SeedFrame
from pyremu.utils.file_ops import write_text_atomic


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


def write_round_summary(
    config: RunConfig,
    kind: str,
    rounds_run: int,
    closure: dict[str, dict],
    retained: list[dict],
) -> None:
    config.output.mkdir(parents=True, exist_ok=True)
    payload = {
        "kind": kind,
        "rounds_run": rounds_run,
        "closure": list(closure.values()),
        "retained_rounds": retained,
    }
    write_text_atomic(
        config.output / "rounds-summary.json",
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
    )


def record_closure(
    closure: dict[str, dict],
    outcome: dict,
    round_index: int,
) -> bool:
    if not outcome["has_change"]:
        return False
    signature = outcome["signature"]
    record = closure.get(signature)
    if record is None:
        closure[signature] = {
            "signature": signature,
            "status": outcome["status"],
            "first_round": round_index,
            "count": 1,
        }
        return True
    record["count"] += 1
    return False


def _retain_round_output(
    config: RunConfig,
    scratch: Path,
    outcome: dict,
    round_index: int,
    signature: str,
) -> tuple[str | None, dict | None]:
    if outcome["is_crashed"]:
        kind = "crash"
        parent = config.output / CRASH_OUTPUT_DIR
    elif outcome["difference_count"] > 0:
        kind = "difference"
        parent = config.output
    else:
        return None, None
    name = f"round-{round_index:06d}-{signature[:8]}"
    destination = _unique_directory(parent, name)
    _relocate_round_output(scratch, destination)
    relative = destination.relative_to(config.output)
    record = {
        "round": round_index,
        "path": relative.as_posix(),
        "kind": kind,
        "signature": signature,
        "status": outcome["status"],
    }
    seed_path = _publish_asset_seed(config, kind, destination, outcome)
    if seed_path is not None:
        record["seed"] = seed_path
    return relative.as_posix(), record


def _publish_asset_seed(
    config: RunConfig,
    kind: str,
    destination: Path,
    outcome: dict,
) -> str | None:
    if config.seed_dir is None:
        return None
    source = destination / "seed-sequence.json"
    if not source.is_file():
        return None
    data = json.loads(source.read_text(encoding="utf-8"))
    data["kind"] = kind
    data["signature"] = outcome["signature"]
    data["status"] = outcome["status"]
    base = config.seed_dir
    if kind == "crash":
        base = base / CRASH_OUTPUT_DIR
    target_dir = base / config.protocol / f"{config.bytes}-{config.chunk_size}"
    target = target_dir / f"{outcome['signature']}.json"
    if not target.exists():
        target_dir.mkdir(parents=True, exist_ok=True)
        write_text_atomic(
            target,
            json.dumps(data, ensure_ascii=False, indent=2) + "\n",
        )
    return target.relative_to(config.seed_dir).as_posix()


def finish_round(
    config: RunConfig,
    scratch: Path,
    outcome: dict,
    round_index: int,
    is_new_change: bool,
) -> tuple[str | None, dict | None]:
    if not is_new_change:
        shutil.rmtree(scratch, ignore_errors=True)
        return None, None
    retained_path, record = _retain_round_output(
        config,
        scratch,
        outcome,
        round_index,
        outcome["signature"],
    )
    if record is None:
        shutil.rmtree(scratch, ignore_errors=True)
    return retained_path, record


def _kernel_coverage_text(outcome: dict) -> str:
    coverage = outcome.get("kernel_coverage")
    if not isinstance(coverage, dict):
        return ""
    parts: list[str] = []
    for role in ("tx", "rx"):
        item = coverage.get(role)
        if not isinstance(item, dict):
            continue
        ratio = item.get("coverage_ratio")
        if isinstance(ratio, (int, float)):
            parts.append(f"{ratio * 100:e}%")
    if not parts:
        return ""
    return f", kern_cov(tx,rx): {','.join(parts)}"


def round_result_line(
    config: RunConfig,
    round_index: int,
    outcome: dict,
) -> str:
    prefix = (
        f"test-proto<{config.bytes},{config.chunk_size}>#{round_index}, "
        f"upd(status,sig): {outcome['status']}-{outcome['signature']}"
    )
    return prefix + _kernel_coverage_text(outcome)


def write_seed_sequence(
    config: RunConfig,
    sequence: tuple[SeedFrame, ...],
) -> None:
    if config.seed_dir is None or not sequence:
        return
    policy = config.policy
    payload = {
        "frames": [item.to_json() for item in sequence],
        "protocol": config.protocol,
        "bytes": config.bytes,
        "chunk_size": config.chunk_size,
        "target_protocol": config.target_protocol,
        "is_reliable_dependencies": config.is_reliable_dependencies,
        "seed": policy.seed if policy is not None else 0,
        "policy": policy.to_json() if policy is not None else None,
    }
    write_text_atomic(
        config.output / "seed-sequence.json",
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
    )


__all__ = [
    "SCRATCH_ROUND",
    "finish_round",
    "record_closure",
    "round_result_line",
    "write_round_summary",
    "write_seed_sequence",
]
