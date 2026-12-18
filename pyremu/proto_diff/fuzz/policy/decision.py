"""链路动作决策结果."""

from __future__ import annotations

from dataclasses import dataclass

from pyremu.proto_diff.event_log import Patch, ReplaySource


@dataclass(frozen=True, slots=True)
class LinkDecision:
    """一次链路动作决策; action 取 pass/drop/corrupt/delay/duplicate/replay."""

    action: str
    patches: tuple[Patch, ...] = ()
    delay_ms: int = 0
    count: int = 1
    replay: ReplaySource | None = None
