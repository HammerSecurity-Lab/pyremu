# SPDX-LICENSE-IDENTIFIER: MIT
"""协议流程报文序列: Broker 捕获的种子序列表示."""

from __future__ import annotations

from dataclasses import dataclass

MAX_SEED_FRAMES = 256
MAX_SEED_BYTES = 1 << 20


@dataclass(frozen=True, slots=True)
class SeedFrame:
    """种子序列中的单个报文; direction 为发送端角色名."""

    direction: str
    frame: bytes

    def to_json(self) -> dict:
        return {
            "direction": self.direction,
            "frame": self.frame.hex(),
        }

    @classmethod
    def from_json(cls, data: dict) -> SeedFrame:
        if not isinstance(data, dict):
            raise ValueError("种子帧必须是 JSON 对象")
        direction = data.get("direction")
        frame = data.get("frame")
        if not isinstance(direction, str) or not direction:
            raise ValueError("种子帧缺少方向")
        if not isinstance(frame, str):
            raise ValueError("种子帧缺少十六进制内容")
        return cls(direction=direction, frame=bytes.fromhex(frame))


@dataclass(frozen=True, slots=True)
class SeedSequence:
    """同一协议流程中按时间排序的报文序列."""

    frames: tuple[SeedFrame, ...] = ()

    def __bool__(self) -> bool:
        return bool(self.frames)

    def __len__(self) -> int:
        return len(self.frames)

    def frames_for(self, source: str) -> tuple[SeedFrame, ...]:
        return tuple(item for item in self.frames if item.direction == source)

    @staticmethod
    def merge(
        first: SeedSequence,
        second: SeedSequence,
    ) -> SeedSequence:
        """合并两个序列, 优先保留 first 的报文并去重, 截断到容量上限."""
        frames: list[SeedFrame] = []
        seen: set[tuple[str, bytes]] = set()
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
]
