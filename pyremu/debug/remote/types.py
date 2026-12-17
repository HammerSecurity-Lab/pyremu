# SPDX-License-Identifier: MIT
"""远程查询的结果类型."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ServiceStatus:
    """服务状态与全部 hart 快照."""

    state: str
    harts: tuple
    power_request: object


@dataclass(frozen=True)
class ConsoleResult:
    """控制台文本."""

    text: str


@dataclass(frozen=True)
class StackResult:
    """调用栈帧."""

    frames: list


__all__ = ["ConsoleResult", "ServiceStatus", "StackResult"]
