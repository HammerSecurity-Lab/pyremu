"""链路动作取值与端点方向文本格式."""

from __future__ import annotations

from enum import StrEnum

DIRECTION_SEPARATOR = "->"


def reverse_direction(direction: str) -> str | None:
    """交换方向文本两端的端点名."""
    parts = direction.split(DIRECTION_SEPARATOR)
    if len(parts) != 2:
        return None
    return f"{parts[1]}{DIRECTION_SEPARATOR}{parts[0]}"


class Action(StrEnum):
    """链路动作."""

    PASS = "pass"
    DROP = "drop"
    CORRUPT = "corrupt"
    DELAY = "delay"
    REORDER = "reorder"
    REPLAY = "replay"
    DUPLICATE = "duplicate"


ACTION_VALUES = frozenset(action.value for action in Action)
NATURAL_ACTION_VALUES = frozenset(
    {
        Action.PASS.value,
        Action.DROP.value,
        Action.CORRUPT.value,
        Action.DELAY.value,
    }
)

__all__ = [
    "ACTION_VALUES",
    "Action",
    "DIRECTION_SEPARATOR",
    "NATURAL_ACTION_VALUES",
    "reverse_direction",
]
