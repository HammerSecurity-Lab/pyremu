# SPDX-LICENSE-IDENTIFIER: MIT
"""按保存的种子报文序列重放链路输入的策略."""

from __future__ import annotations

from pyremu.proto_diff.fuzz.policy import LinkDecision
from pyremu.proto_diff.fuzz.policy.source import PolicyHooks
from pyremu.proto_diff.fuzz.seed_sequence import SeedSequence
from pyremu.proto_diff.ops import (
    Patch,
)
from pyremu.trace.coverage import CoverageUpdate


class SequenceReplayPolicy(PolicyHooks):
    """按来源顺序把每条输入帧替换为该来源保存的下一帧."""

    def __init__(self, sequence: SeedSequence) -> None:
        self._sequence = sequence
        grouped: dict[str, list[bytes]] = {}
        for item in sequence.frames:
            grouped.setdefault(item.direction, []).append(item.frame)
        self._frames = {
            source: tuple(frames) for source, frames in grouped.items()
        }
        self._cursor: dict[str, int] = {}

    @property
    def seed(self) -> int:
        return 0

    @property
    def mutations(self) -> tuple:
        return ()

    def start_round(self) -> None:
        self._cursor.clear()

    def event_for(
        self,
        direction: str,
        index: int,
        frame: bytes,
    ) -> LinkDecision | None:
        source = direction.split("->", 1)[0]
        frames = self._frames.get(source)
        if frames is None:
            return None
        cursor = self._cursor.get(source, 0)
        if cursor >= len(frames):
            return None
        target = frames[cursor]
        self._cursor[source] = cursor + 1
        if target == frame:
            return None
        return LinkDecision(
            "corrupt",
            patches=(
                Patch(
                    offset=0,
                    delete=len(frame),
                    insert=target,
                    operation="seed-replay",
                ),
            ),
        )

    def observe(self, direction, index, frame, records) -> None:
        pass

    def on_feedback(self, feedback) -> None:
        pass

    def on_round_outcome(self, is_changed: bool) -> None:
        pass

    def add_sequence(self, sequence: SeedSequence) -> None:
        pass

    def on_block_coverage(self, update: CoverageUpdate) -> None:
        pass

    def to_json(self) -> dict:
        return {
            "mode": "seed-replay",
            "frames": len(self._sequence),
        }


__all__ = ["SequenceReplayPolicy"]
