"""逐轮覆盖归因与变异记录提取的用例."""

from __future__ import annotations

import json
from pathlib import Path
import random

from pyremu.proto_diff.event_log import EventLog, FrameRecord, MutationRecord
from pyremu.proto_diff.fuzz.attribution import CoverageAttributor
from pyremu.proto_diff.fuzz.mutation import (
    MutationRequest,
    MutationStrategy,
)
from pyremu.proto_diff.fuzz.outcome import ParseOutcome
from pyremu.proto_diff.fuzz.policy import LinkPolicy
from pyremu.proto_diff.ops import (
    Action,
    Patch,
)
from pyremu.trace.coverage import CoverageUpdate


def _ipv4_tcp_frame() -> bytes:
    eth = bytes(12) + b"\x08\x00"
    ip = (
        b"\x45\x00"
        + (40).to_bytes(2, "big")
        + b"\x00\x00\x00\x00"
        + b"\x40\x06\x00\x00"
        + bytes([10, 0, 0, 1])
        + bytes([10, 0, 0, 2])
    )
    tcp = (
        (1234).to_bytes(2, "big")
        + (80).to_bytes(2, "big")
        + bytes(8)
        + b"\x50\x12"
        + (1024).to_bytes(2, "big")
        + bytes(6)
    )
    return eth + ip + tcp


def test_patch_field_round_trips_json() -> None:
    patch = Patch(
        offset=22,
        delete=1,
        insert=b"\x01",
        expect=b"\x40",
        operation="set",
        field="ipv4.ttl",
    )
    assert Patch.from_json(patch.to_json()) == patch
    assert "field" not in Patch(offset=0).to_json()


def test_mutation_request_patch_records_field_path() -> None:
    frame = _ipv4_tcp_frame()
    patch = MutationRequest("ipv4.ttl", MutationStrategy.SET, 1).mutate(
        frame,
        random.Random(0),
    )
    assert patch is not None
    assert patch.field == "ipv4.ttl"

    span_patch = MutationRequest(
        "ipv4.ttl",
        MutationStrategy.INVERT,
        end_field="tcp.flags",
    ).mutate(frame, random.Random(0))
    assert span_patch is not None
    assert span_patch.field == "ipv4.ttl..tcp.flags"


def test_event_log_mutation_records_skips_pass_frames() -> None:
    log = EventLog(
        header={"v": 1},
        frames=(
            FrameRecord(
                direction="tx->rx",
                frame=1,
                action="pass",
                output={"status": "ok"},
            ),
            FrameRecord(
                direction="tx->rx",
                frame=2,
                action="corrupt",
                output={"status": "truncated"},
                patches=(
                    Patch(
                        offset=22,
                        delete=1,
                        insert=b"\x01",
                        operation="set",
                        field="ipv4.ttl",
                    ),
                ),
            ),
            FrameRecord(direction="rx->tx", frame=1, action="drop"),
        ),
        footer={},
    )

    records = log.mutation_records()

    assert [record.action for record in records] == [
        Action.CORRUPT,
        Action.DROP,
    ]
    corrupt, drop = records
    assert corrupt.direction == "tx->rx"
    assert corrupt.frame_index == 2
    assert corrupt.field_paths == ("ipv4.ttl",)
    assert corrupt.operations == ("set",)
    assert corrupt.outcome == ParseOutcome("truncated", 0)
    assert corrupt.outcome is not None and corrupt.outcome.is_early_reject
    assert drop.outcome is None


def test_attributor_records_only_novel_coverage() -> None:
    attributor = CoverageAttributor()
    mutation = MutationRecord(
        direction="tx->rx",
        frame_index=1,
        action=Action.CORRUPT,
        field_paths=("ipv4.ttl",),
        operations=("set",),
        outcome=ParseOutcome("ok", 2),
    )
    policy = LinkPolicy(seed=7)

    first = attributor.observe(
        round_index=1,
        update=CoverageUpdate(blocks=frozenset({0x1000})),
        mutations=(mutation,),
        policy=policy,
    )
    assert first is not None
    assert first.blocks == (0x1000,)
    assert first.edges == {}
    assert first.fields == ("ipv4.ttl",)
    assert first.operations == ("set",)
    assert first.policy == {"mode": "link", "seed": 7}
    assert first.mutations[0].action == "corrupt"

    repeated = attributor.observe(
        round_index=2,
        update=CoverageUpdate(blocks=frozenset({0x1000})),
    )
    assert repeated is None

    third = attributor.observe(
        round_index=3,
        update=CoverageUpdate(
            blocks=frozenset({0x1000, 0x2000}),
            transitions=frozenset({(0x1000, 0x2000)}),
        ),
        mutations=(mutation,),
        policy=policy,
    )
    assert third is not None
    assert third.blocks == (0x2000,)
    assert third.edges == {0x1000: (0x2000,)}
    assert attributor.covered_block_count == 2
    assert attributor.covered_transition_count == 1
    assert len(attributor.entries) == 2


def test_attributor_writes_json(tmp_path: Path) -> None:
    attributor = CoverageAttributor()
    attributor.observe(
        round_index=1,
        update=CoverageUpdate(blocks=frozenset({0x1000})),
    )
    path = tmp_path / "coverage-attribution.json"

    attributor.write_json(path)

    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["covered_block_count"] == 1
    assert data["covered_transition_count"] == 0
    assert data["entries"][0]["round"] == 1
