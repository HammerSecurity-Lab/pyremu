# SPDX-LICENSE-IDENTIFIER: MIT
"""一轮传输测试后向覆盖率语料与崩溃目录的登记."""

from __future__ import annotations

import json

from bsp.trig_proto.types import RunConfig, RunResult
from pyremu.crypto import sha256_hex
from pyremu.proto_diff.fuzz.corpus import CoverageCorpus
from pyremu.proto_diff.fuzz.policy.source import policy_summary
from pyremu.utils.file_ops import file_lock


def record_corpus(config: RunConfig, broker, result: RunResult) -> None:
    corpus_dir = config.paths.corpus_dir
    if corpus_dir is None:
        return
    policy = config.transport.policy
    seed = policy.seed if policy is not None else 0
    payload = {
        "protocol": config.transport.protocol,
        "payload_bytes": config.transport.payload_bytes,
        "chunk_size": config.transport.chunk_size,
        "transport": config.transport.mode,
        "target_protocol": config.fuzz.target_protocol,
        "reliable_dependencies": config.fuzz.is_reliable_dependencies,
        "outcome": {
            "is_success": result.is_success,
            "timed_out": result.timed_out,
            "timeout_layer": result.timeout_layer,
        },
        "policy": policy_summary(policy),
    }
    coverage = broker.coverage_set()
    for report in (result.coverage.sender, result.coverage.receiver):
        if report is not None:
            coverage.add_block_update(report.update)
    sequence = broker.captured_sequence()
    lock_path = corpus_dir.parent / f".{corpus_dir.name}.lock"
    with file_lock(lock_path):
        corpus = CoverageCorpus.open(corpus_dir / CoverageCorpus.FILENAME)
        corpus.record(
            payload,
            coverage,
            seed=seed,
            sequence=sequence,
        )


def record_crash(config: RunConfig, broker, result: RunResult) -> None:
    corpus_dir = config.paths.corpus_dir
    if corpus_dir is None:
        return
    payload = {
        "protocol": config.transport.protocol,
        "payload_bytes": config.transport.payload_bytes,
        "chunk_size": config.transport.chunk_size,
        "timeout_layer": result.timeout_layer,
        "sender": result.sender.to_json(),
        "receiver": result.receiver.to_json(),
        "sequence": [item.to_json() for item in broker.captured_sequence()],
    }
    text = (
        json.dumps(
            payload,
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    digest = sha256_hex(text)[:16]
    directory = corpus_dir / "crashes"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"crash-{digest}.json").write_text(
        text,
        encoding="utf-8",
    )


__all__ = ["record_corpus", "record_crash"]
