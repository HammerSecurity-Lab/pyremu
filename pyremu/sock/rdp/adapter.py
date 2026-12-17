# SPDX-LICENSE-IDENTIFIER: MIT
"""协议适配接口: 分帧、请求增量解码与响应编码.

服务端与传输层只依赖本接口; 私有协议与 GDB Remote Serial Protocol 各自
实现一个适配器.
"""

from __future__ import annotations

from typing import Protocol

from pyremu.sock.rdp.msg import Pause, Request, Response, StopEvent


class ProtocolAdapter(Protocol):
    """一种调试协议的编解码适配器."""

    name: str
    version: int
    capabilities: frozenset[str]

    def on_connect(self) -> None:
        """连接建立后重置增量解码状态."""

    def on_close(self) -> None:
        """连接关闭后清理增量解码状态."""

    def feed(self, data: bytes) -> list[Request | Pause]:
        """追加字节并返回已经完整的请求与暂停事件."""

    def encode(self, item: Response | StopEvent) -> bytes:
        """把响应或停止通知编码为字节."""


__all__ = ["ProtocolAdapter"]
