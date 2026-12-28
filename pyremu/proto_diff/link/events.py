"""链路动作事件与动作表.

动作表按 ``(方向, 帧序号)`` 索引; 事件由 JSON 动作表加载或策略生成.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path

from pyremu.proto_diff.event_log import CAPTURES, ReplaySource
from pyremu.proto_diff.fuzz.policy import LinkPolicy, PolicySource
from pyremu.proto_diff.ops import (
    Action,
    DIRECTION_SEPARATOR,
    Patch,
    Patches,
)
from pyremu.proto_diff.types import FrameKey
from pyremu.utils.cast import cast_int, cast_str

SCHEDULE_VERSION = 1
UnfiredEvents = tuple[dict, ...]


@dataclass(frozen=True, slots=True)
class FrameEvent:
    """对某一方向某一帧的动作."""

    direction: str
    frame: int
    action: Action
    patches: Patches = ()
    replay: ReplaySource | None = None
    count: int = 1
    delay_ms: int = 0

    def validate(self) -> None:
        """校验字段组合是否满足动作语义."""
        if not self.direction or DIRECTION_SEPARATOR not in self.direction:
            raise ValueError("动作项缺少方向")
        if self.frame < 1:
            raise ValueError("帧序号必须从 1 开始")
        if self.action is Action.CORRUPT and not self.patches:
            raise ValueError("corrupt 事件缺少字节编辑")
        if self.action is not Action.CORRUPT and self.patches:
            raise ValueError("只有 corrupt 事件可以带字节编辑")
        if self.action is Action.REPLAY:
            if self.replay is None:
                raise ValueError("replay 事件缺少来源")
            if self.replay.direction != self.direction:
                raise ValueError("重放来源必须与动作同方向")
            if self.count < 1:
                raise ValueError("重放次数必须为正数")
        elif self.replay is not None:
            raise ValueError("只有 replay 事件可以带来源")
        if self.action is Action.DUPLICATE and self.count < 1:
            raise ValueError("重复投递次数必须为正数")
        if self.delay_ms < 0:
            raise ValueError("延迟时间不能为负")

    def to_json(self) -> dict:
        fields: dict = {
            "direction": self.direction,
            "frame": self.frame,
            "action": self.action.value,
        }
        if self.patches:
            fields["patches"] = [patch.to_json() for patch in self.patches]
        if self.replay is not None:
            fields["replay"] = self.replay.to_json()
        if self.action is Action.REPLAY or self.action is Action.DUPLICATE:
            fields["count"] = self.count
        if self.delay_ms:
            fields["delay_ms"] = self.delay_ms
        return fields

    @classmethod
    def from_json(cls, item: dict) -> FrameEvent:
        """由 JSON 对象构造并校验一个动作项."""
        if not isinstance(item, dict):
            raise ValueError("动作项必须是 JSON 对象")
        patches_raw = item.get("patches", ())
        if not isinstance(patches_raw, (list, tuple)):
            raise ValueError("patches 必须是数组")
        replay_raw = item.get("replay")
        if replay_raw is not None and not isinstance(replay_raw, dict):
            raise ValueError("replay 必须是 JSON 对象")
        direction = cast_str(item.get("direction", ""))
        frame = cast_int(item.get("frame", 0))
        count = cast_int(item.get("count", 1))
        delay_ms = cast_int(item.get("delay_ms", 0))
        action_raw = cast_str(item.get("action", ""))
        try:
            action = Action(action_raw)
        except ValueError as exc:
            raise ValueError(f"未知动作: {action_raw}") from exc
        event = cls(
            direction=direction,
            frame=frame,
            action=action,
            patches=tuple(Patch.from_json(patch) for patch in patches_raw),
            replay=(
                ReplaySource.from_json(replay_raw)
                if isinstance(replay_raw, dict)
                else None
            ),
            count=count,
            delay_ms=delay_ms,
        )
        event.validate()
        return event


@dataclass
class FrameSchedule:
    """按方向与帧序号索引的动作表."""

    events: dict[FrameKey, FrameEvent]
    capture: str = "meta"
    replay_sources: frozenset[FrameKey] = frozenset()
    policy: PolicySource | None = None
    _fired: set[FrameKey] = field(default_factory=set)

    @classmethod
    def from_dict(cls, data: dict) -> FrameSchedule:
        if data.get("version") != SCHEDULE_VERSION:
            raise ValueError("不支持的动作表版本")
        capture = data.get("capture", "meta")
        if capture not in CAPTURES:
            raise ValueError(f"未知捕获模式: {capture}")
        events: dict[FrameKey, FrameEvent] = {}
        for item in data.get("events", ()):
            event = FrameEvent.from_json(item)
            key = (event.direction, event.frame)
            if key in events:
                raise ValueError(f"重复的动作项: {key}")
            events[key] = event
        replay_sources = frozenset(
            (event.replay.direction, event.replay.frame)
            for event in events.values()
            if event.replay is not None
        )
        policy_data = data.get("policy")
        policy = (
            LinkPolicy.from_json(policy_data)
            if isinstance(policy_data, dict)
            else None
        )
        return cls(
            events=events,
            capture=capture,
            replay_sources=replay_sources,
            policy=policy,
        )

    @classmethod
    def load(cls, path: Path) -> FrameSchedule:
        """从 JSON 文件加载动作表."""
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("动作表必须是 JSON 对象")
        return cls.from_dict(data)

    def get(self, direction: str, frame: int) -> FrameEvent | None:
        return self.events.get((direction, frame))

    def mark_fired(self, direction: str, frame: int) -> None:
        self._fired.add((direction, frame))

    def unfired(self) -> UnfiredEvents:
        return tuple(
            {
                "direction": direction,
                "frame": frame,
                "action": event.action.value,
            }
            for (direction, frame), event in sorted(self.events.items())
            if (direction, frame) not in self._fired
        )
