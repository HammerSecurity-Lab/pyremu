# SPDX-LICENSE-IDENTIFIER: MIT
"""协议状态覆盖率跟踪与语料持久化.

覆盖率由解析后的协议状态字段、链路动作与语义反馈组成; 语料按覆盖签名
增量积累, 只有产生新覆盖的条目才写入磁盘.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, replace
import json
from pathlib import Path
import random
from typing import Any

from pyremu.basic_types.automaton import START_STATE
from pyremu.crypto import blake2s_hex
from pyremu.proto_diff.event_log import FrameRecord
from pyremu.proto_diff.frame_link.semantics import SemanticFeedback
from pyremu.proto_diff.fuzz.seed_sequence import SeedFrame
from pyremu.trace.archive import BlockTraceData
from pyremu.trace.coverage import CoverageReport
from pyremu.utils.file_ops import write_text_atomic
from pyremu.utils.txt_fmt import encode_json
from pyremu.utils.wrapper import raise_as

CORPUS_VERSION = 2
LEGACY_CORPUS_VERSION = 1


class CoverageTracker:
    """累积协议状态覆盖 token."""

    def __init__(self) -> None:
        self._tokens: set[str] = set()

    @property
    def tokens(self) -> frozenset[str]:
        return frozenset(self._tokens)

    def add(self, token: str) -> bool:
        """登记一个覆盖 token; 首次出现时返回 True."""
        if token in self._tokens:
            return False
        self._tokens.add(token)
        return True

    def add_record(self, record: FrameRecord) -> bool:
        """从一条帧记录提取动作、补丁与协议字段覆盖."""
        is_new = self.add(f"action:{record.action}")
        for patch in record.patches:
            is_new |= self.add(f"patch:{patch.operation or 'unknown'}")
        if record.output is not None:
            is_new |= self._walk("", record.output)
        return is_new

    def add_feedback(self, feedback: SemanticFeedback) -> bool:
        """登记一次语义反馈覆盖."""
        return self.add(
            f"feedback:{feedback.protocol}:"
            f"{feedback.kind.value}:{feedback.rule}"
        )

    def add_block_coverage(self, report: CoverageReport) -> bool:
        """登记离线轨迹覆盖到的基本块."""
        is_new = False
        for token in report.block_tokens:
            is_new |= self.add(token)
        return is_new

    def add_block_trace(self, data: BlockTraceData) -> bool:
        """登记一份基本块执行轨迹覆盖到的基本块."""
        return self.add_block_coverage(CoverageReport.from_trace(data))

    def _walk(self, prefix: str, value: Any) -> bool:
        if isinstance(value, dict):
            result = False
            for key in sorted(value):
                child = f"{prefix}.{key}" if prefix else str(key)
                result |= self._walk(child, value[key])
            return result
        if isinstance(value, list):
            if not value:
                return self.add(f"{prefix}=empty")
            result = self.add(f"{prefix}=count:{min(len(value), 16)}")
            for index, item in enumerate(value[:16]):
                result |= self._walk(f"{prefix}[{index}]", item)
            return result
        return self.add(self._leaf_token(prefix, value))

    @staticmethod
    def _leaf_token(prefix: str, value: Any) -> str:
        if isinstance(value, bool):
            return f"{prefix}={value}"
        if isinstance(value, str):
            if len(value) <= 64:
                return f"{prefix}={value}"
            return f"{prefix}=text:{blake2s_hex(value, 8)}"
        if isinstance(value, int):
            if -1 <= value <= 255:
                return f"{prefix}={value}"
            return f"{prefix}=int:{blake2s_hex(str(value), 8)}"
        return f"{prefix}=other"


@dataclass(frozen=True, slots=True)
class CorpusEntry:
    """一条产生新覆盖的语料条目."""

    entry_id: int
    seed: int
    payload: dict
    coverage: tuple[str, ...]
    hits: int = 1
    sequence: tuple[SeedFrame, ...] = ()

    def to_json(self, sequence_refs: list[int] | None = None) -> dict:
        fields = {
            "entry_id": self.entry_id,
            "seed": self.seed,
            "payload": self.payload,
            "coverage": list(self.coverage),
            "hits": self.hits,
        }
        if self.sequence:
            if sequence_refs is not None:
                fields["sequence_refs"] = list(sequence_refs)
            else:
                fields["sequence"] = [item.to_json() for item in self.sequence]
        return fields

    @classmethod
    def from_json(cls, data: dict) -> CorpusEntry:
        sequence = tuple(
            SeedFrame.from_json(item) for item in data.get("sequence", ())
        )
        return cls(
            entry_id=int(data["entry_id"]),
            seed=int(data.get("seed", 0)),
            payload=dict(data.get("payload", {})),
            coverage=tuple(str(item) for item in data.get("coverage", ())),
            hits=int(data.get("hits", 1)),
            sequence=sequence,
        )


class CoverageCorpus:
    """按新覆盖增量积累并持久化语料."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._entries: list[CorpusEntry] = []
        self._covered: set[str] = set()
        if path.is_file():
            if self._load():
                self._save()

    @property
    def path(self) -> Path:
        return self._path

    @property
    def entries(self) -> tuple[CorpusEntry, ...]:
        return tuple(self._entries)

    @property
    def covered(self) -> frozenset[str]:
        return frozenset(self._covered)

    def record(
        self,
        payload: dict,
        coverage: Iterable[str],
        seed: int = 0,
        sequence: tuple[SeedFrame, ...] = (),
    ) -> CorpusEntry | None:
        """仅在出现全局新覆盖时保存条目与种子序列."""
        tokens = set(coverage)
        new_tokens = tokens - self._covered
        if not new_tokens:
            return None
        self._covered.update(new_tokens)
        if sequence and any(
            item.sequence == tuple(sequence) for item in self._entries
        ):
            self._save()
            return None
        entry = CorpusEntry(
            entry_id=len(self._entries) + 1,
            seed=seed,
            payload=dict(payload),
            coverage=tuple(sorted(new_tokens)),
            sequence=tuple(sequence),
        )
        self._entries.append(entry)
        self._save()
        return entry

    def select(self, seed: int = 0) -> CorpusEntry | None:
        """确定性选择一个语料条目; 语料为空时返回 None."""
        if not self._entries:
            return None
        return random.Random(seed).choice(self._entries)

    def _save(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        frames: list[dict] = []
        frame_ids: dict[tuple[str, bytes], int] = {}
        encoded: list[dict] = []
        for entry in self._entries:
            refs: list[int] = []
            for frame in entry.sequence:
                key = (frame.direction, frame.frame)
                index = frame_ids.get(key)
                if index is None:
                    index = len(frames)
                    frame_ids[key] = index
                    frames.append(frame.to_json())
                refs.append(index)
            encoded.append(entry.to_json(refs if entry.sequence else None))
        data = {
            "version": CORPUS_VERSION,
            "covered": sorted(self._covered),
            "frames": frames,
            "entries": encoded,
        }
        write_text_atomic(
            self._path,
            encode_json(data, indent=2, is_sorted=True) + "\n",
        )

    def _load(self) -> bool:
        with raise_as(
            (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError),
            ValueError(f"语料文件无法读取: {self._path}"),
        ):
            data = json.loads(self._path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("语料文件格式非法")
        version = data.get("version")
        if version not in (CORPUS_VERSION, LEGACY_CORPUS_VERSION):
            raise ValueError("不支持的语料版本")
        return self._restore(data, version != CORPUS_VERSION)

    def _restore(self, data: dict, is_migrated: bool) -> bool:
        covered: set[str] = set()
        for item in data.get("covered", ()):
            token = str(item)
            migrated = _migrate_coverage_token(token)
            if migrated != (token,):
                is_migrated = True
            covered.update(migrated)
        frame_pool = [
            SeedFrame.from_json(item) for item in data.get("frames", ())
        ]
        entries: list[CorpusEntry] = []
        seen_tokens: set[str] = set()
        seen_sequences: set[tuple[SeedFrame, ...]] = set()
        for item in data.get("entries", ()):
            sequence, is_legacy_sequence = _decode_sequence(item, frame_pool)
            is_migrated |= is_legacy_sequence
            entry = CorpusEntry.from_json({**item, "sequence": ()})
            normalized: set[str] = set()
            for token in entry.coverage:
                migrated = _migrate_coverage_token(token)
                if migrated != (token,):
                    is_migrated = True
                normalized.update(migrated)
            delta = normalized - seen_tokens
            if delta != set(entry.coverage):
                is_migrated = True
                entry = replace(entry, coverage=tuple(sorted(delta)))
            seen_tokens.update(delta)
            if sequence:
                if sequence in seen_sequences:
                    is_migrated = True
                    continue
                seen_sequences.add(sequence)
            entry = replace(
                entry,
                entry_id=len(entries) + 1,
                sequence=sequence,
            )
            if entry.entry_id != int(item["entry_id"]):
                is_migrated = True
            entries.append(entry)
        self._covered = covered | seen_tokens
        self._entries = entries
        return is_migrated


def _decode_sequence(
    item: dict,
    frame_pool: list[SeedFrame],
) -> tuple[tuple[SeedFrame, ...], bool]:
    """解析条目序列, 返回序列与是否为旧的内嵌序列格式."""
    if "sequence_refs" in item:
        refs = item["sequence_refs"]
        if not isinstance(refs, list):
            raise ValueError("语料条目的 sequence_refs 必须是数组")
        frames: list[SeedFrame] = []
        for ref in refs:
            if (
                not isinstance(ref, int)
                or isinstance(ref, bool)
                or not 0 <= ref < len(frame_pool)
            ):
                raise ValueError("语料条目的序列引用无效")
            frames.append(frame_pool[ref])
        return tuple(frames), False
    if "sequence" in item:
        frames = item["sequence"]
        if not isinstance(frames, list):
            raise ValueError("语料条目的 sequence 必须是数组")
        return (
            tuple(SeedFrame.from_json(entry) for entry in frames),
            True,
        )
    return (), False


def _migrate_coverage_token(token: str) -> tuple[str, ...]:
    """把旧版含临时状态编号的覆盖 token 规范化为语义签名."""
    if token.startswith("state:"):
        state = token[len("state:") :]
        if state == START_STATE or state.startswith("state-"):
            return ()
        return (token,)
    if token.startswith("transition:"):
        parts = token.split(":")
        if (
            len(parts) >= 4
            and (parts[1] == START_STATE or parts[1].startswith("state-"))
            and parts[-1].startswith("state-")
        ):
            signature = ":".join(parts[2:-1])
            return (f"state:{signature}", f"transition:{signature}")
        return (token,)
    return (token,)


def block_coverage_tokens(
    reports: Iterable[CoverageReport | None],
) -> frozenset[str]:
    """合并多份覆盖报告的已覆盖基本块 token."""
    tokens: set[str] = set()
    for report in reports:
        if report is not None:
            tokens.update(report.block_tokens)
    return frozenset(tokens)


__all__ = [
    "CorpusEntry",
    "CoverageCorpus",
    "CoverageTracker",
    "block_coverage_tokens",
]
