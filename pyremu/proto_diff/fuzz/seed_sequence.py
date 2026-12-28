# SPDX-LICENSE-IDENTIFIER: MIT
"""协议流程报文序列: Broker 捕获的种子序列表示."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum

from pyremu.basic_types import FloatValues, NamedBytes

MAX_SEED_FRAMES = 256
MAX_SEED_BYTES = 1 << 20
SelectionWeights = tuple[float, float]


class SequenceMutation(IntEnum):
    """每轮对种子序列施加的结构变异."""

    NONE = 0
    DUPLICATE = 1
    DELETE = 2
    SWAP = 3
    TRUNCATE = 4
    REPEAT = 5
    INSERT = 6
    REORDER = 7
    COMBINE = 8
    JOINT = 9


@dataclass(frozen=True, slots=True)
class SeedSequenceProbability:
    """种子序列策略各动作分量的相对权重.

    delegate 与 seed 是每帧选择基础策略或下一段种子帧的权重; unchanged 与
    其余分量是每轮序列结构变异的权重, 全部通过 normalize_weights 归一化.
    """

    delegate: float = 0.0
    seed: float = 1.0
    unchanged: float = 1.0
    duplicate: float = 0.0
    delete: float = 0.0
    swap: float = 0.0
    truncate: float = 0.0
    repeat: float = 0.0
    insert: float = 0.0
    reorder: float = 0.0
    combine: float = 0.0
    joint: float = 0.0

    def __post_init__(self) -> None:
        if any(weight < 0.0 for weight in self.weights):
            raise ValueError("权重必须是非负数")

    @property
    def weights(self) -> FloatValues:
        return (
            self.unchanged,
            self.duplicate,
            self.delete,
            self.swap,
            self.truncate,
            self.repeat,
            self.insert,
            self.reorder,
            self.combine,
            self.joint,
        )

    @property
    def selection_weights(self) -> SelectionWeights:
        return self.seed, self.delegate


@dataclass(frozen=True, slots=True)
class SeedFrame:
    """种子序列中的单个报文; direction 为发送端角色名."""

    direction: str
    frame: bytes

    def to_json(self) -> dict:
        return {self.direction: self.frame.hex()}

    @classmethod
    def from_json(cls, data: dict) -> SeedFrame:
        if not isinstance(data, dict) or len(data) != 1:
            raise ValueError("种子帧必须是单键对象")
        direction, raw = next(iter(data.items()))
        if not isinstance(direction, str) or not direction:
            raise ValueError("种子帧缺少方向")
        if not isinstance(raw, str):
            raise ValueError("种子帧缺少十六进制内容")
        return cls(direction=direction, frame=bytes.fromhex(raw))


SeedFrames = tuple[SeedFrame, ...]


@dataclass(frozen=True, slots=True)
class SeedSequence:
    """同一协议流程中按时间排序的报文序列."""

    frames: SeedFrames = ()

    def __bool__(self) -> bool:
        return bool(self.frames)

    def __len__(self) -> int:
        return len(self.frames)

    def frames_for(self, source: str) -> SeedFrames:
        return tuple(item for item in self.frames if item.direction == source)

    @staticmethod
    def merge(
        first: SeedSequence,
        second: SeedSequence,
    ) -> SeedSequence:
        """合并两个序列, 优先保留 first 的报文并去重, 截断到容量上限."""
        frames: list[SeedFrame] = []
        seen: set[NamedBytes] = set()
        total_bytes = 0
        for item in (*first.frames, *second.frames):
            key = (item.direction, item.frame)
            if key in seen:
                continue
            if (
                len(frames) >= MAX_SEED_FRAMES
                or total_bytes + len(item.frame) > MAX_SEED_BYTES
            ):
                break
            seen.add(key)
            frames.append(item)
            total_bytes += len(item.frame)
        return SeedSequence(tuple(frames))

    def to_json(self) -> dict:
        return {"frames": [frame.to_json() for frame in self.frames]}

    @classmethod
    def from_json(cls, data: dict) -> SeedSequence:
        if not isinstance(data, dict):
            raise ValueError("种子序列必须是 JSON 对象")
        frames = data.get("frames", ())
        if not isinstance(frames, list):
            raise ValueError("种子序列 frames 必须是数组")
        return cls(frames=tuple(SeedFrame.from_json(item) for item in frames))


__all__ = [
    "MAX_SEED_BYTES",
    "MAX_SEED_FRAMES",
    "SeedFrame",
    "SeedSequence",
    "SeedSequenceProbability",
    "SequenceMutation",
]
