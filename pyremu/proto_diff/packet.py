"""帧与传输层解析器的基类.

链路层解析器把整帧转换为事件日志的元数据; 传输层解析器由链路层解析器
按协议号调用. 具体协议位于 ``pyremu.proto_diff.protocols`` 下.
"""

from __future__ import annotations

from abc import ABC, abstractmethod


class FrameParser(ABC):
    """把整帧转换为事件日志元数据."""

    name: str

    @abstractmethod
    def parse(
        self,
        frame: bytes,
        is_include_payload: bool = False,
    ) -> dict:
        """返回 ``length``、``status`` 与已解析各层的字段."""


class TransportParser(ABC):
    """某种传输协议的头部解析器."""

    protocol: int
    name: str

    @abstractmethod
    def parse(
        self,
        frame: bytes,
        start: int,
    ) -> tuple[dict | None, str]:
        """解析位于 ``start`` 的传输层头.

        返回 ``(transport, status)``; 头不完整时 ``transport`` 为 ``None``,
        ``status`` 为 ``truncated``.
        """
