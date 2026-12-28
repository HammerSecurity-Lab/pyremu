"""运行期策略源协议."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from pyremu.proto_diff.event_log import ReplaySource
from pyremu.proto_diff.fuzz.seed_sequence import SeedSequence
from pyremu.proto_diff.ops import Patches
from pyremu.proto_diff.semantics import SemanticFeedback
from pyremu.trace.coverage import CoverageUpdate

_POLICY_KEYS = (
    "seed",
    "round",
    "arm_count",
    "current_arm",
    "current_direction",
    "focus_phase",
    "focus_action",
)


@dataclass(frozen=True, slots=True)
class LinkDecision:
    """一次链路动作决策; action 取 pass/drop/corrupt/delay/duplicate/replay."""

    action: str
    patches: Patches = ()
    delay_ms: int = 0
    count: int = 1
    replay: ReplaySource | None = None


class PolicyHooks:
    """轮次挂载点的默认实现, 按需覆写具体策略."""

    def start_round(self) -> None: ...

    def on_round_outcome(self, is_changed: bool) -> None: ...

    def add_sequence(self, sequence: SeedSequence) -> None: ...

    def on_block_coverage(self, update: CoverageUpdate) -> None:
        """接收一轮离线基本块与迁移覆盖; 默认不调整策略."""
        ...


class PolicySource(Protocol):
    """运行期策略源: 给出单帧动作并在投递后接收反馈."""

    @property
    def seed(self) -> int: ...

    @property
    def mutations(self) -> tuple: ...

    def start_round(self) -> None: ...

    def on_round_outcome(self, is_changed: bool) -> None: ...

    def add_sequence(self, sequence: SeedSequence) -> None: ...

    def event_for(
        self,
        direction: str,
        index: int,
        frame: bytes,
    ) -> LinkDecision | None: ...

    def observe(
        self,
        direction: str,
        index: int,
        frame: bytes,
        records: tuple,
    ) -> None: ...

    def on_feedback(self, feedback: SemanticFeedback) -> None: ...

    def on_block_coverage(self, update: CoverageUpdate) -> None: ...

    def to_json(self) -> dict: ...


def policy_summary_data(data: dict) -> dict:
    """从策略完整 JSON 中提取归因与语料使用的摘要字段."""
    result = {"mode": data.get("mode", "link")}
    for key in _POLICY_KEYS:
        value = data.get(key)
        if isinstance(value, str) and value:
            result[key] = value
        elif isinstance(value, int) and not isinstance(value, bool):
            result[key] = value
    return result


def policy_summary(policy: PolicySource | None) -> dict:
    """返回策略的轻量摘要, 用于归因与语料记录."""
    if policy is None:
        return {}
    return policy_summary_data(policy.to_json())
