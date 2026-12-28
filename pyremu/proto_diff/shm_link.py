# SPDX-LICENSE-IDENTIFIER: MIT
"""共享内存帧链路: 端点与模拟网络环境之间不使用宿主套接字.

四个有界队列组成两条双向通路: 端点发送到 Broker, Broker 发回端点. 队列由
共享内存与进程间条件变量实现, 具体见 ``basic_types.SharedQueue``. 链路既可由
fork 出的子进程继承, 也可作为 spawn 的参数交给子进程重新映射.
"""

from __future__ import annotations

from pyremu.basic_types import BYTES_CODEC, SharedQueue
from pyremu.sock.errors import NetLinkError
from pyremu.sock.net_link import MAX_LINK_FRAME, NetLink
from pyremu.utils.wrapper import raise_as

DEFAULT_CAPACITY = 1 << 20
ROLES = ("tx", "rx")
QueuePair = tuple[SharedQueue[bytes], SharedQueue[bytes]]
EndpointQueues = dict[str, QueuePair]


def _frame_queue(capacity: int) -> SharedQueue[bytes]:
    return SharedQueue[bytes].create(capacity, codec=BYTES_CODEC)


class SharedNetLink(NetLink):
    """在两条共享内存队列上收发完整以太帧."""

    def __init__(
        self,
        outgoing: SharedQueue[bytes],
        incoming: SharedQueue[bytes],
    ) -> None:
        self._outgoing = outgoing
        self._incoming = incoming

    def send(self, frame: bytes) -> None:
        if len(frame) > MAX_LINK_FRAME:
            raise ValueError("frame exceeds link limit")
        with raise_as(RuntimeError, NetLinkError("link closed")):
            self._outgoing.put(bytes(frame))

    def receive(self, timeout: float) -> bytes | None:
        frame = self._incoming.get(timeout)
        if frame is None and self._incoming.is_closed:
            raise NetLinkError("link closed by peer")
        return frame

    @property
    def queued_bytes(self) -> int:
        outgoing = (
            0 if self._outgoing.is_closed else self._outgoing.pending_bytes
        )
        return outgoing + self._incoming.pending_bytes

    def close(self, timeout: float | None = None) -> None:
        """关闭两个方向, 使对端阻塞的接收返回."""
        self._outgoing.close(timeout)
        self._incoming.close(timeout)


class SharedFrameHub:
    """一对端点的共享内存队列集合."""

    def __init__(
        self,
        endpoint_queues: EndpointQueues,
    ) -> None:
        self._endpoint_queues = endpoint_queues

    @classmethod
    def create(
        cls,
        capacity: int = DEFAULT_CAPACITY,
    ) -> SharedFrameHub:
        queues: EndpointQueues = {}
        for role in ROLES:
            queues[role] = (_frame_queue(capacity), _frame_queue(capacity))
        return cls(queues)

    def endpoint_link(self, role: str) -> SharedNetLink:
        """端点的链路: 第一个队列写出, 第二个队列读入."""
        outgoing, incoming = self._endpoint_queues[role]
        return SharedNetLink(outgoing, incoming)

    def broker_link(self, role: str) -> SharedNetLink:
        """Broker 的链路: 队列方向与端点相反."""
        outgoing, incoming = self._endpoint_queues[role]
        return SharedNetLink(incoming, outgoing)

    def broker_links(self) -> dict[str, SharedNetLink]:
        """Broker 使用的全部链路."""
        return {role: self.broker_link(role) for role in ROLES}

    def reset(self) -> None:
        """清空全部队列并重新打开, 供下一轮复用."""
        for outgoing, incoming in self._endpoint_queues.values():
            outgoing.reset()
            incoming.reset()

    def close(self, timeout: float | None = None) -> None:
        """关闭全部队列并释放本进程的映射."""
        for outgoing, incoming in self._endpoint_queues.values():
            outgoing.close(timeout)
            incoming.close(timeout)
        for outgoing, incoming in self._endpoint_queues.values():
            outgoing.detach()
            incoming.detach()

    def unlink(self) -> None:
        for outgoing, incoming in self._endpoint_queues.values():
            outgoing.unlink()
            incoming.unlink()
