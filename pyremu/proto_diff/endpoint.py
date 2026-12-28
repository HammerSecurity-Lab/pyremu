"""最小用户态端点配置与实现.

端点基类与收发流程位于 ``pyremu.proto_diff.types.Endpoint``. 端点不创建
链路, 由调用方传入已经连通的 ``NetLink``; ``run`` 结束时关闭该链路, 使
Broker 的接收线程得知端点退出.
"""

from __future__ import annotations

from dataclasses import dataclass

from pyremu.basic_types import BytesValues
from pyremu.proto_diff.types import Endpoint
from pyremu.sock.net_link import NetLink


@dataclass(frozen=True)
class EndpointConfig:
    """端点的收发帧与等待参数."""

    send_frames: BytesValues = ()
    echo: bool = False
    expect: int = 0
    timeout_s: float = 2.0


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
        if self.config.echo:
            link.send(frame)


__all__ = ["EndpointConfig", "MinimalEndpoint"]
