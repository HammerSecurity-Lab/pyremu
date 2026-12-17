"""最小用户态端点基类与收发模型.

端点不创建链路, 由调用方传入已经连通的 ``NetLink``. ``run`` 结束时关闭该
链路, 使 Broker 的接收线程得知端点退出.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from contextlib import closing
from dataclasses import dataclass
import threading
import time
from typing import Any

from pyremu.sock.errors import NetLinkError
from pyremu.sock.net_link import NetLink


@dataclass(frozen=True)
class EndpointConfig:
    """端点的收发帧与等待参数."""

    send_frames: tuple[bytes, ...] = ()
    echo: bool = False
    expect: int = 0
    timeout_s: float = 2.0


class Endpoint(ABC):
    """链路上收发帧的端点基类."""

    config: Any

    def run(
        self,
        link: NetLink,
        stop_event: threading.Event | None = None,
    ) -> list[bytes]:
        received: list[bytes] = []
        with closing(link):
            self._send_initial(link)
            deadline = time.monotonic() + self.config.timeout_s
            while stop_event is None or not stop_event.is_set():
                if time.monotonic() >= deadline:
                    break
                try:
                    frame = link.receive(0.1)
                except NetLinkError:
                    break
                if frame is None:
                    continue
                payload = self._decode(frame)
                if payload is None:
                    continue
                received.append(payload)
                self._after_receive(link, frame, payload)
                if (
                    self.config.expect > 0
                    and len(received) >= self.config.expect
                ):
                    break
        return received

    @abstractmethod
    def _send_initial(self, link: NetLink) -> None:
        """发送端点启动时的初始帧."""

    @abstractmethod
    def _decode(self, frame: bytes) -> bytes | None:
        """从链路帧取出端点载荷; 不属于本端点的帧返回 None."""

    def _after_receive(
        self,
        link: NetLink,
        frame: bytes,
        payload: bytes,
    ) -> None:
        """收到载荷后的可选处理."""
        del link, frame, payload


class MinimalEndpoint(Endpoint):
    """最小的收发模型: 发送给定帧, 接收并可选回显."""

    def __init__(self, config: EndpointConfig) -> None:
        self.config = config

    def _send_initial(self, link: NetLink) -> None:
        for frame in self.config.send_frames:
            link.send(frame)

    def _decode(self, frame: bytes) -> bytes | None:
        return frame

    def _after_receive(
        self,
        link: NetLink,
        frame: bytes,
        payload: bytes,
    ) -> None:
        del payload
        if self.config.echo:
            link.send(frame)
