# SPDX-LICENSE-IDENTIFIER: MIT
"""目标侧调试服务: 把请求分派到已有的 TargetBackend 操作."""

from __future__ import annotations

import threading
from typing import Any, Callable

from pyremu.debug.backend import TargetBackend
from pyremu.debug.remote.types import (
    ConsoleResult,
    ServiceStatus,
    StackResult,
)
from pyremu.sock.rdp.msg import Request, Response


class DebugService:
    """通过 TargetBackend 访问目标的只读查询服务."""

    def __init__(self, backend: TargetBackend) -> None:
        self._backend = backend
        self._state = "running"
        self._lock = threading.Lock()
        self._ops: dict[str, Callable[[dict[str, Any]], dict]] = {
            "status": self._status,
            "console": self._console,
            "stack": self._stack,
        }

    @property
    def state(self) -> str:
        with self._lock:
            return self._state

    def set_state(self, state: str) -> None:
        """更新服务状态: running、stopped 或 exiting."""
        with self._lock:
            self._state = state

    def handle(self, request: Request) -> Response:
        """按操作表处理一次请求; 未知操作返回错误响应."""
        handler = self._ops.get(request.op)
        if handler is None:
            return Response(False, error=f"未知操作: {request.op}")
        try:
            return Response(True, result=handler(request.args))
        except (KeyError, TypeError, ValueError, IndexError) as exc:
            return Response(False, error=str(exc))

    def _status(self, _args: dict[str, Any]) -> ServiceStatus:
        snapshot = self._backend.status_snapshot()
        return ServiceStatus(
            self.state,
            snapshot.harts,
            snapshot.power_request,
        )

    def _console(self, args: dict[str, Any]) -> ConsoleResult:
        return ConsoleResult(
            self._backend.console_text(int(args.get("max_bytes", 16384)))
        )

    def _stack(self, args: dict[str, Any]) -> StackResult:
        return StackResult(
            self._backend.stack_frames(
                int(args.get("hart", 0)),
                int(args.get("max_frames", 32)),
            )
        )


__all__ = ["ConsoleResult", "DebugService", "ServiceStatus", "StackResult"]
