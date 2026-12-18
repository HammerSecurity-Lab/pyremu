"""覆盖率反馈与语料积累机制用例."""

from __future__ import annotations

import json
from pathlib import Path

from pyremu.proto_diff.event_log import FrameRecord
from pyremu.proto_diff.frame_link.semantics import (
    FeedbackKind,
    SemanticFeedback,
)
from pyremu.proto_diff.fuzz.corpus import (
    block_coverage_tokens,
    CoverageCorpus,
    CoverageTracker,
)
from pyremu.proto_diff.fuzz.seed_sequence import SeedFrame, SeedSequence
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
    assert "action:pass" in tracker.tokens
    assert "transport.tcp.flags=2" in tracker.tokens
    assert tracker.add_feedback(
        SemanticFeedback(
            protocol="tcp",
            kind=FeedbackKind.VALID_RESPONSE,
            direction="b->a",
            rule="tcp.syn",
        )
    )
    assert "feedback:tcp:ok_resp:tcp.syn" in tracker.tokens
    assert not tracker.add("action:pass")
    assert not tracker.add_record(_record())


def test_coverage_corpus_persists_only_new_coverage(tmp_path: Path) -> None:
    path = tmp_path / "corpus" / "corpus.json"
    corpus = CoverageCorpus(path)
    entry = corpus.record(
        {"protocol": "tcp", "policy": {"seed": 1}},
        ("a", "b"),
        seed=1,
    )
    assert entry is not None
    assert entry.entry_id == 1
    assert corpus.record({"protocol": "tcp"}, ("a", "b"), seed=2) is None
    entry = corpus.record(
        {"protocol": "tcp", "policy": {"seed": 3}},
        ("b", "c", "d"),
        seed=3,
    )
    assert entry is not None
    assert entry.entry_id == 2
    assert corpus.covered == frozenset({"a", "b", "c", "d"})

    restored = CoverageCorpus(path)
    assert [item.entry_id for item in restored.entries] == [1, 2]
    assert restored.covered == corpus.covered
    assert restored.entries[1].payload["policy"] == {"seed": 3}
    assert restored.select(0) in restored.entries


def test_coverage_corpus_stores_only_new_tokens_per_entry(
    tmp_path: Path,
) -> None:
    path = tmp_path / "corpus" / "corpus.json"
    corpus = CoverageCorpus(path)
    first = corpus.record({"protocol": "tcp"}, ("a", "b", "c"), seed=1)
    assert first is not None
    second = corpus.record({"protocol": "tcp"}, ("c", "d"), seed=2)
    assert second is not None
    assert second.coverage == ("d",)
    assert corpus.covered == frozenset({"a", "b", "c", "d"})


def test_coverage_corpus_migrates_legacy_state_tokens(
    tmp_path: Path,
) -> None:
    path = tmp_path / "corpus" / "corpus.json"
    path.parent.mkdir(parents=True)
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "covered": [
                    "state:start",
                    "transition:start:tcp:ok_resp:tcp.syn:state-0",
                    "state:state-0",
                    "transition:state-0:tcp:ok_resp:tcp.data:state-1",
                    "state:state-1",
                    "action:pass",
                ],
                "entries": [
                    {
                        "entry_id": 1,
                        "seed": 1,
                        "payload": {},
                        "coverage": [
                            "state:start",
                            "transition:start:tcp:ok_resp:tcp.syn:state-0",
                            "state:state-0",
                            "transition:state-0:tcp:ok_resp:tcp.data:state-1",
                            "state:state-1",
                            "action:pass",
                        ],
                        "hits": 1,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    corpus = CoverageCorpus(path)
    assert "state:tcp:ok_resp:tcp.syn" in corpus.covered
    assert "transition:tcp:ok_resp:tcp.syn" in corpus.covered
    assert "state:tcp:ok_resp:tcp.data" in corpus.covered
    assert "transition:tcp:ok_resp:tcp.data" in corpus.covered
    assert not any("state-" in token for token in corpus.covered)
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert not any("state-" in token for token in saved["covered"])


def test_coverage_corpus_persists_seed_sequence(tmp_path: Path) -> None:
    path = tmp_path / "corpus" / "corpus.json"
    corpus = CoverageCorpus(path)
    sequence = (
        SeedFrame("tx", b"first"),
        SeedFrame("rx", b"second"),
    )
    entry = corpus.record(
        {"protocol": "tcp"},
        ("token",),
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
    path = tmp_path / "corpus" / "corpus.json"
    corpus = CoverageCorpus(path)
    sequence = (
        SeedFrame("tx", b"same"),
        SeedFrame("rx", b"other"),
        SeedFrame("tx", b"same"),
    )
    entry = corpus.record(
        {"protocol": "hci"},
        ("a",),
        seed=1,
        sequence=sequence,
    )
    assert entry is not None
    assert (
        corpus.record(
            {"protocol": "hci"},
            ("b",),
            seed=2,
            sequence=sequence,
        )
        is None
    )
    second = corpus.record(
        {"protocol": "hci"},
        ("c",),
        seed=3,
        sequence=(SeedFrame("rx", b"other"),),
    )
    assert second is not None
    assert corpus.covered == frozenset({"a", "b", "c"})

    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved["version"] == 2
    assert saved["frames"] == [
        {"direction": "tx", "frame": b"same".hex()},
        {"direction": "rx", "frame": b"other".hex()},
    ]
    assert saved["entries"][0]["sequence_refs"] == [0, 1, 0]
    assert saved["entries"][1]["sequence_refs"] == [1]

    restored = CoverageCorpus(path)
    assert [item.entry_id for item in restored.entries] == [1, 2]
    assert restored.entries[0].sequence == sequence
    assert restored.entries[1].sequence == (SeedFrame("rx", b"other"),)
    assert restored.covered == corpus.covered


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
    assert "block:0x0000000080000000" in tracker.tokens
    assert "block:0x0000000080000010" in tracker.tokens
    assert not tracker.add_block_coverage(report)
    assert block_coverage_tokens((report, None)) == report.block_tokens
