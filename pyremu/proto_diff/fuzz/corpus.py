# SPDX-LICENSE-IDENTIFIER: MIT
"""协议状态覆盖率跟踪与语料持久化.

覆盖率由解析后的协议状态字段、链路动作与语义反馈组成; 语料按覆盖签名
增量积累, 只有产生新覆盖的条目才写入磁盘.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from pathlib import Path
import pickle
import random
import struct
import zlib

from pyremu.basic_types import IntQuad
from pyremu.proto_diff.event_log import FrameRecord
from pyremu.proto_diff.fuzz.seed_sequence import SeedFrames
from pyremu.proto_diff.ops import Action
from pyremu.proto_diff.semantics import SemanticFeedback
from pyremu.trace.archive import BlockTraceData
from pyremu.trace.coverage import (
    BlockTransition,
    CoverageReport,
    CoverageUpdate,
)
from pyremu.utils.file_ops import file_signature
from pyremu.utils.wrapper import raise_as


@dataclass(slots=True)
class CoverageSet:
    """按覆盖类别保存的结构化覆盖集合."""

    blocks: set[int] = field(default_factory=set)
    edges: set[BlockTransition] = field(default_factory=set)
    actions: set[Action] = field(default_factory=set)
    patches: set[str] = field(default_factory=set)
    feedback: set[str] = field(default_factory=set)
    states: set[str] = field(default_factory=set)
    transitions: set[str] = field(default_factory=set)

    @property
    def is_empty(self) -> bool:
        return not (
            self.blocks
            or self.edges
            or self.actions
            or self.patches
            or self.feedback
            or self.states
            or self.transitions
        )

    def copy(self) -> CoverageSet:
        return CoverageSet(
            blocks=set(self.blocks),
            edges=set(self.edges),
            actions=set(self.actions),
            patches=set(self.patches),
            feedback=set(self.feedback),
            states=set(self.states),
            transitions=set(self.transitions),
        )

    def add_action(self, action: Action) -> bool:
        return self._insert(self.actions, action)

    def add_patch(self, operation: str) -> bool:
        return self._insert(self.patches, operation)

    def add_feedback(self, signature: str) -> bool:
        return self._insert(self.feedback, signature)

    def add_state(self, signature: str) -> bool:
        return self._insert(self.states, signature)

    def add_transition(self, signature: str) -> bool:
        return self._insert(self.transitions, signature)

    def add_block_update(self, update: CoverageUpdate) -> bool:
        is_new = not update.blocks <= self.blocks
        is_new |= not update.transitions <= self.edges
        self.blocks.update(update.blocks)
        self.edges.update(update.transitions)
        return is_new

    def update(self, other: CoverageSet) -> bool:
        """并入 other, 返回是否出现新覆盖."""
        is_new = self._merge(self.blocks, other.blocks)
        is_new |= self._merge(self.edges, other.edges)
        is_new |= self._merge(self.actions, other.actions)
        is_new |= self._merge(self.patches, other.patches)
        is_new |= self._merge(self.feedback, other.feedback)
        is_new |= self._merge(self.states, other.states)
        is_new |= self._merge(self.transitions, other.transitions)
        return is_new

    def is_subset_of(self, other: CoverageSet) -> bool:
        return (
            self.blocks <= other.blocks
            and self.edges <= other.edges
            and self.actions <= other.actions
            and self.patches <= other.patches
            and self.feedback <= other.feedback
            and self.states <= other.states
            and self.transitions <= other.transitions
        )

    def difference(self, other: CoverageSet) -> CoverageSet:
        return CoverageSet(
            blocks=self.blocks - other.blocks,
            edges=self.edges - other.edges,
            actions=self.actions - other.actions,
            patches=self.patches - other.patches,
            feedback=self.feedback - other.feedback,
            states=self.states - other.states,
            transitions=self.transitions - other.transitions,
        )

    def __len__(self) -> int:
        return (
            len(self.blocks)
            + len(self.edges)
            + len(self.actions)
            + len(self.patches)
            + len(self.feedback)
            + len(self.states)
            + len(self.transitions)
        )

    def as_dict(self) -> dict:
        """返回按覆盖类别组织的映射表示."""
        result: dict[str, object] = {}
        if self.blocks:
            result["blocks"] = [
                f"0x{address:016x}" for address in sorted(self.blocks)
            ]
        if self.edges:
            edges: dict[str, list[str]] = {}
            for source, destination in sorted(self.edges):
                edges.setdefault(f"0x{source:016x}", []).append(
                    f"0x{destination:016x}"
                )
            result["edges"] = edges
        for key, values in (
            ("actions", self.actions),
            ("patches", self.patches),
            ("feedback", self.feedback),
            ("states", self.states),
            ("transitions", self.transitions),
        ):
            if values:
                result[key] = sorted(values)
        return result

    @staticmethod
    def _insert(target: set, value: object) -> bool:
        if value in target:
            return False
        target.add(value)
        return True

    @staticmethod
    def _merge(target: set, source: set) -> bool:
        if source <= target:
            return False
        target.update(source)
        return True


class CoverageTracker:
    """累积协议状态覆盖与轨迹覆盖."""

    def __init__(self) -> None:
        self._coverage = CoverageSet()

    @property
    def update(self) -> CoverageUpdate:
        return CoverageUpdate(
            blocks=frozenset(self._coverage.blocks),
            transitions=frozenset(self._coverage.edges),
        )

    @property
    def count(self) -> int:
        return len(self._coverage)

    def snapshot(self) -> CoverageSet:
        return self._coverage.copy()

    def add_action(self, action: Action) -> bool:
        return self._coverage.add_action(Action(action))

    def add_record(self, record: FrameRecord) -> bool:
        """从一条帧记录提取动作与补丁覆盖."""
        is_new = self._coverage.add_action(Action(record.action))
        for patch in record.patches:
            is_new |= self._coverage.add_patch(patch.operation or "unknown")
        return is_new

    def add_feedback(self, feedback: SemanticFeedback) -> bool:
        """登记一次语义反馈覆盖."""
        return self._coverage.add_feedback(
            f"{feedback.protocol}:{feedback.kind.value}:{feedback.rule}"
        )

    def add_state(self, signature: str) -> bool:
        return self._coverage.add_state(signature)

    def add_transition(self, signature: str) -> bool:
        return self._coverage.add_transition(signature)

    def add_block_coverage(self, report: CoverageReport) -> bool:
        """登记离线轨迹覆盖到的基本块及其迁移."""
        return self._coverage.add_block_update(report.update)

    def add_block_trace(self, data: BlockTraceData) -> bool:
        """登记一份基本块执行轨迹覆盖到的基本块及其迁移."""
        return self.add_block_coverage(CoverageReport.from_trace(data))


@dataclass(frozen=True, slots=True)
class CorpusEntry:
    """一条产生新覆盖的语料条目."""

    entry_id: int
    seed: int
    hits: int
    payload: dict
    coverage: CoverageSet
    sequence: SeedFrames = ()


CorpusEntries = tuple[CorpusEntry, ...]


class CoverageCorpus:
    """按新覆盖增量积累并持久化语料."""

    _instances: dict[Path, CoverageCorpus] = {}
    MAGIC = b"PDCF"
    VERSION = 6
    FILENAME = "corpus.bin"
    _HEADER = struct.Struct("<4sH")
    _FRAME_HEADER = struct.Struct("<I")
    _ENTRY_KIND = 1
    _COVERAGE_KIND = 2

    def __init__(self, path: Path) -> None:
        self._path = path
        self._entries: list[CorpusEntry] = []
        self._covered = CoverageSet()
        self._sequences: set[SeedFrames] = set()
        self._stamp: IntQuad | None = None
        if path.is_file():
            self._load()
        self._refresh_stamp()

    @property
    def path(self) -> Path:
        return self._path

    def is_current(self) -> bool:
        """返回内存副本是否与磁盘文件一致."""
        try:
            stamp = file_signature(self._path)
        except OSError:
            stamp = None
        return stamp == self._stamp

    @property
    def entries(self) -> CorpusEntries:
        return tuple(self._entries)

    @property
    def covered(self) -> CoverageSet:
        return self._covered.copy()

    def record(
        self,
        payload: dict,
        coverage: CoverageSet,
        seed: int = 0,
        sequence: SeedFrames = (),
    ) -> CorpusEntry | None:
        """仅在出现全局新覆盖时保存条目与种子序列."""
        if coverage.is_subset_of(self._covered):
            return None
        new_coverage = coverage.difference(self._covered)
        if new_coverage.is_empty:
            return None
        self._covered.update(new_coverage)
        if sequence:
            sequence = tuple(sequence)
            if sequence in self._sequences:
                self._append(self._COVERAGE_KIND, new_coverage)
                return None
        entry = CorpusEntry(
            entry_id=len(self._entries) + 1,
            seed=seed,
            hits=1,
            payload=dict(payload),
            coverage=new_coverage,
            sequence=tuple(sequence),
        )
        self._entries.append(entry)
        if sequence:
            self._sequences.add(sequence)
        self._append(self._ENTRY_KIND, entry)
        return entry

    def select(self, seed: int = 0) -> CorpusEntry | None:
        """确定性选择一个语料条目; 语料为空时返回 None."""
        if not self._entries:
            return None
        return random.Random(seed).choice(self._entries)

    @classmethod
    def open(cls, path: Path) -> CoverageCorpus:
        """返回按路径缓存的语料对象; 磁盘被外部修改时重新加载."""
        resolved = path.resolve()
        cached = cls._instances.get(resolved)
        if cached is not None and cached.is_current():
            return cached
        corpus = cls(path)
        cls._instances[resolved] = corpus
        return corpus

    def _append(self, kind: int, data: object) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        body = pickle.dumps((kind, data), protocol=pickle.HIGHEST_PROTOCOL)
        compressed = zlib.compress(body)
        frame = self._FRAME_HEADER.pack(len(compressed)) + compressed
        is_new = not self._path.is_file() or self._path.stat().st_size == 0
        if is_new:
            frame = self._HEADER.pack(self.MAGIC, self.VERSION) + frame
        with self._path.open("ab") as stream:
            stream.write(frame)
        self._refresh_stamp()

    def _refresh_stamp(self) -> None:
        try:
            self._stamp = file_signature(self._path)
        except OSError:
            self._stamp = None

    def _load(self) -> None:
        raw = self._path.read_bytes()
        with raise_as(
            (
                TypeError,
                EOFError,
                pickle.UnpicklingError,
                zlib.error,
            ),
            ValueError(f"语料文件无法读取: {self._path}"),
        ):
            self._load_binary(raw)

    def _load_binary(self, raw: bytes) -> None:
        if len(raw) < self._HEADER.size:
            raise ValueError("语料文件头不完整")
        magic, version = self._HEADER.unpack_from(raw)
        if magic != self.MAGIC or version != self.VERSION:
            raise ValueError(f"不支持的标识或类型: {magic}:{version}")
        self._entries = []
        self._covered = CoverageSet()
        self._sequences = set()
        offset = self._HEADER.size
        while offset < len(raw):
            if len(raw) - offset < self._FRAME_HEADER.size:
                raise ValueError("语料记录头不完整")
            (size,) = self._FRAME_HEADER.unpack_from(raw, offset)
            offset += self._FRAME_HEADER.size
            end = offset + size
            if end > len(raw):
                raise ValueError("语料记录长度不完整")
            kind, data = pickle.loads(zlib.decompress(raw[offset:end]))
            offset = end
            if kind == self._COVERAGE_KIND and isinstance(data, CoverageSet):
                self._covered.update(data)
                continue
            if kind != self._ENTRY_KIND or not isinstance(data, CorpusEntry):
                raise ValueError("语料记录内容非法")
            entry = data
            if entry.sequence:
                if entry.sequence in self._sequences:
                    continue
                self._sequences.add(entry.sequence)
            delta = entry.coverage.difference(self._covered)
            self._covered.update(delta)
            self._entries.append(
                replace(
                    entry,
                    entry_id=len(self._entries) + 1,
                    coverage=delta,
                )
            )


__all__ = [
    "CorpusEntry",
    "CoverageCorpus",
    "CoverageSet",
    "CoverageTracker",
]
