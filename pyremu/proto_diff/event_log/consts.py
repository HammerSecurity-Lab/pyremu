"""事件日志的版本、动作集合与捕获模式常量."""

from __future__ import annotations

from pyremu.proto_diff.ops.actions import (
    ACTION_VALUES,
    NATURAL_ACTION_VALUES,
)

LOG_VERSION = 1
ACTIONS = ACTION_VALUES
NATURAL_ACTIONS = NATURAL_ACTION_VALUES
CAPTURES = frozenset({"meta", "event", "full"})
