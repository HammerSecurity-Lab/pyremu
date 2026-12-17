# SPDX-LICENSE-IDENTIFIER: MIT
"""与协议无关的调试请求、响应与异步事件.

本模块只表达调试语义, 不包含分帧、校验、请求编号或传输方式.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Request:
    """一次调试请求."""

    op: str
    args: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Response:
    """一次调试请求的结果或错误."""

    is_ok: bool
    result: Any = None
    error: str | None = None


@dataclass(frozen=True)
class Pause:
    """传输线程送达的暂停事件, 由协议适配器自行识别."""

    reason: str = "interrupt"


@dataclass(frozen=True)
class StopEvent:
    """与请求无关的停止通知, 如断点命中或全部 hart 停机."""

    reason: str
    hart: int = 0
    pc: int = 0


class ProtocolError(ValueError):
    """请求或响应不符合协议约束."""


__all__ = [
    "Pause",
    "ProtocolError",
    "Request",
    "Response",
    "StopEvent",
]
