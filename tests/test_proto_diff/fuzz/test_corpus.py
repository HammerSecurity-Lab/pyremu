"""覆盖率反馈与语料积累机制用例."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from pyremu.proto_diff.event_log import FrameRecord
from pyremu.proto_diff.fuzz.corpus import (
    CoverageCorpus,
    CoverageSet,
    CoverageTracker,
)
from pyremu.proto_diff.fuzz.seed_sequence import SeedFrame, SeedSequence
from pyremu.proto_diff.ops import Action
from pyremu.proto_diff.semantics import (
    FeedbackKind,
    SemanticFeedback,
)
from pyremu.trace import BlockTraceData, BlockTraceRecord, CoverageReport


def _record(
    action: str = "pass",
    *,
    flags: int = 2,
) -> FrameRecord:
    meta = {
        "status": "ok",
        "transport": {"tcp": {"flags": flags, "payload_length": 0}},
    }
    return FrameRecord(
        direction="a->b",
        frame=1,
        action=action,
        input=meta,
        output=meta,
    )


def test_coverage_tracker_collects_state_and_feedback_tokens() -> None:
    tracker = CoverageTracker()
    assert tracker.add_record(_record())
    snapshot = tracker.snapshot()
    assert snapshot.actions == {Action.PASS}
    assert tracker.add_feedback(
        SemanticFeedback(
            protocol="tcp",
            kind=FeedbackKind.VALID_RESPONSE,
            direction="b->a",
            rule="tcp.syn",
        )
    )
    assert "tcp:ok_resp:tcp.syn" in tracker.snapshot().feedback
    assert not tracker.add_action("pass")
    assert not tracker.add_record(_record())


def test_coverage_tracker_ignores_volatile_output_values() -> None:
    tracker = CoverageTracker()
    first = FrameRecord(
        direction="a->b",
        frame=1,
        action="pass",
        output={
            "status": "ok",
            "transport": {"tcp": {"flags": 2, "seq": 0x12345678}},
            "payload_b64": "AAAA",
        },
    )
    second = replace(
        first,
        output={
            "status": "ok",
            "transport": {"tcp": {"flags": 2, "seq": 0x87654321}},
            "payload_b64": "BBBB",
        },
    )
    assert tracker.add_record(first)
    assert not tracker.add_record(second)


def test_coverage_set_as_dict_uses_block_and_edge_mapping() -> None:
    coverage = CoverageSet(
        blocks={0x1234},
        edges={(0x1234, 0x4567), (0x1234, 0x4568)},
        actions={"pass"},
    )
    assert coverage.as_dict() == {
        "blocks": ["0x0000000000001234"],
        "edges": {
            "0x0000000000001234": [
                "0x0000000000004567",
                "0x0000000000004568",
            ]
        },
        "actions": ["pass"],
    }


def test_coverage_corpus_persists_only_new_coverage(tmp_path: Path) -> None:
    path = tmp_path / "corpus" / CoverageCorpus.FILENAME
    corpus = CoverageCorpus(path)
    entry = corpus.record(
        {"protocol": "tcp", "policy": {"seed": 1}},
        CoverageSet(actions={Action.PASS, Action.DROP}),
        seed=1,
    )
    assert entry is not None
    assert entry.entry_id == 1
    assert (
        corpus.record(
            {"protocol": "tcp"},
            CoverageSet(actions={Action.PASS, Action.DROP}),
            seed=2,
        )
        is None
    )
    entry = corpus.record(
        {"protocol": "tcp", "policy": {"seed": 3}},
        CoverageSet(actions={Action.DROP, Action.CORRUPT, Action.DELAY}),
        seed=3,
    )
    assert entry is not None
    assert entry.entry_id == 2
    assert corpus.covered == CoverageSet(
        actions={Action.PASS, Action.DROP, Action.CORRUPT, Action.DELAY}
    )

    restored = CoverageCorpus(path)
    assert [item.entry_id for item in restored.entries] == [1, 2]
    assert restored.covered == corpus.covered
    assert restored.entries[1].payload["policy"] == {"seed": 3}
    assert restored.select(0) in restored.entries


def test_coverage_corpus_appends_without_rewriting_prefix(
    tmp_path: Path,
) -> None:
    path = tmp_path / "corpus" / CoverageCorpus.FILENAME
    corpus = CoverageCorpus(path)
    corpus.record(
        {"protocol": "tcp"},
        CoverageSet(actions={Action.PASS}),
        seed=1,
    )
    first = path.read_bytes()
    second = corpus.record(
        {"protocol": "tcp"},
        CoverageSet(actions={Action.DROP}),
        seed=2,
    )
    assert second is not None
    raw = path.read_bytes()
    assert raw.startswith(first)
    restored = CoverageCorpus(path)
    assert [item.entry_id for item in restored.entries] == [1, 2]
    assert restored.covered == CoverageSet(actions={Action.PASS, Action.DROP})


def test_coverage_corpus_stores_only_new_tokens_per_entry(
    tmp_path: Path,
) -> None:
    path = tmp_path / "corpus" / CoverageCorpus.FILENAME
    corpus = CoverageCorpus(path)
    first = corpus.record(
        {"protocol": "tcp"},
        CoverageSet(actions={Action.PASS, Action.DROP, Action.CORRUPT}),
        seed=1,
    )
    assert first is not None
    second = corpus.record(
        {"protocol": "tcp"},
        CoverageSet(actions={Action.CORRUPT, Action.DELAY}),
        seed=2,
    )
    assert second is not None
    assert second.coverage == CoverageSet(actions={Action.DELAY})
    assert corpus.covered == CoverageSet(
        actions={Action.PASS, Action.DROP, Action.CORRUPT, Action.DELAY}
    )


def test_coverage_corpus_persists_seed_sequence(tmp_path: Path) -> None:
    path = tmp_path / "corpus" / CoverageCorpus.FILENAME
    corpus = CoverageCorpus(path)
    sequence = (
        SeedFrame("tx", b"first"),
        SeedFrame("rx", b"second"),
    )
    entry = corpus.record(
        {"protocol": "tcp"},
        CoverageSet(actions={Action.DROP}),
        seed=1,
        sequence=sequence,
    )
    assert entry is not None
    assert entry.sequence == sequence

    restored = CoverageCorpus(path)
    assert restored.entries[0].sequence == sequence
    restored_sequence = SeedSequence.from_json(
        SeedSequence(restored.entries[0].sequence).to_json()
    )
    assert restored_sequence.frames == sequence


def test_coverage_corpus_shares_frames_and_dedupes_sequences(
    tmp_path: Path,
) -> None:
    path = tmp_path / "corpus" / CoverageCorpus.FILENAME
    corpus = CoverageCorpus(path)
    sequence = (
        SeedFrame("tx", b"same"),
        SeedFrame("rx", b"other"),
        SeedFrame("tx", b"same"),
    )
    entry = corpus.record(
        {"protocol": "hci"},
        CoverageSet(actions={Action.PASS}),
        seed=1,
        sequence=sequence,
    )
    assert entry is not None
    assert (
        corpus.record(
            {"protocol": "hci"},
            CoverageSet(actions={Action.DROP}),
            seed=2,
            sequence=sequence,
        )
        is None
    )
    second = corpus.record(
        {"protocol": "hci"},
        CoverageSet(actions={Action.CORRUPT}),
        seed=3,
        sequence=(SeedFrame("rx", b"other"),),
    )
    assert second is not None
    assert corpus.covered == CoverageSet(
        actions={Action.PASS, Action.DROP, Action.CORRUPT}
    )

    assert path.read_bytes().startswith(CoverageCorpus.MAGIC)

    restored = CoverageCorpus(path)
    assert [item.entry_id for item in restored.entries] == [1, 2]
    assert restored.entries[0].sequence == sequence
    assert restored.entries[1].sequence == (SeedFrame("rx", b"other"),)
    assert restored.covered == corpus.covered


def test_coverage_corpus_binary_roundtrip_typed_tokens(
    tmp_path: Path,
) -> None:
    path = tmp_path / "corpus" / CoverageCorpus.FILENAME
    corpus = CoverageCorpus(path)
    coverage = CoverageSet(
        blocks={0x80455430},
        edges={(0x805AFC56, 0x804B499E)},
        actions={Action.PASS},
        patches={"seed"},
        feedback={"tcp:ok_resp:tcp.syn"},
    )
    corpus.record({"protocol": "tcp"}, coverage, seed=1)
    raw = path.read_bytes()
    assert raw.startswith(CoverageCorpus.MAGIC)
    assert b"block:" not in raw
    restored = CoverageCorpus(path)
    assert restored.entries[0].coverage == coverage
    assert restored.covered == coverage


def test_coverage_tracker_registers_block_trace_tokens() -> None:
    data = BlockTraceData(
        records=(
            BlockTraceRecord(0x8000_0000, 4, 0),
            BlockTraceRecord(0x8000_0010, 8, 0),
        )
    )
    report = CoverageReport.from_trace(data)
    tracker = CoverageTracker()
    assert tracker.add_block_trace(data)
    assert tracker.snapshot().blocks == {0x8000_0000, 0x8000_0010}
    assert not tracker.add_block_coverage(report)
    assert tracker.update == report.update


def test_corpus_open_reuses_cache_and_reloads_external_change(
    tmp_path: Path,
) -> None:
    path = tmp_path / "corpus" / CoverageCorpus.FILENAME
    first = CoverageCorpus.open(path)
    first.record(
        {"protocol": "tcp"},
        CoverageSet(actions={Action.PASS}),
        seed=1,
    )
    assert CoverageCorpus.open(path) is first
    assert first.covered == CoverageSet(actions={Action.PASS})

    external = CoverageCorpus(path)
    external.record(
        {"protocol": "tcp"},
        CoverageSet(actions={Action.DROP}),
        seed=2,
    )
    refreshed = CoverageCorpus.open(path)
    assert refreshed is not first
    assert refreshed.covered == CoverageSet(actions={Action.PASS, Action.DROP})
