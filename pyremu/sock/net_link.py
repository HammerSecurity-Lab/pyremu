"""帧级链路连接: 端点与模拟网络环境之间的传输.

链路只承载完整以太帧, 不解释协议; 帧带四字节大端长度前缀.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from contextlib import suppress
from pathlib import Path
import select
import socket
import struct
import time

from pyremu.sock.errors import NetLinkError
from pyremu.utils.wrapper import raise_as

FRAME_HEADER_SIZE = 4
MAX_LINK_FRAME = 1 << 16
RECV_BUFFER_SIZE = 4096


class NetLink(ABC):
    """端点与模拟网络环境之间的收发接口."""

    @abstractmethod
    def send(self, frame: bytes) -> None:
        """发送一个完整以太帧."""

    @abstractmethod
    def receive(self, timeout: float | None) -> bytes | None:
        """在 timeout 秒内接收一个帧; 超时返回 None, 为 None 时阻塞."""

    @abstractmethod
    def close(self, timeout: float | None = None) -> None:
        """关闭连接; ``timeout`` 为等待共享收尾状态的上限."""

    @property
    def queued_bytes(self) -> int:
        """返回链路队列中尚未读出的字节数."""
        return 0


class SocketNetLink(NetLink):
    """基于 Unix 域流式套接字的链路连接."""

    def __init__(
        self,
        path: str | Path | None = None,
        sock: socket.socket | None = None,
    ) -> None:
        if sock is None and path is None:
            raise ValueError("path or sock is required")
        elif sock is None:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.connect(str(path))
            except OSError as exc:
                sock.close()
                raise NetLinkError(f"link connect failed: {exc}") from exc
        self._sock = sock
        self._buffer = bytearray()
        self._is_closed = False

    def send(self, frame: bytes) -> None:
        if self._is_closed:
            raise NetLinkError("link is closed")
        if len(frame) > MAX_LINK_FRAME:
            raise ValueError("frame exceeds link limit")
        with raise_as(OSError, NetLinkError("link send failed")):
            self._sock.sendall(struct.pack("!I", len(frame)) + bytes(frame))

    def receive(self, timeout: float | None) -> bytes | None:
        if self._is_closed:
            raise NetLinkError("link is closed")
        deadline = None if timeout is None else time.monotonic() + timeout
        with raise_as(OSError, NetLinkError("link receive failed")):
            while True:
                frame = self._take_frame()
                if frame is not None:
                    return frame
                if deadline is None:
                    chunk = self._sock.recv(RECV_BUFFER_SIZE)
                    if not chunk:
                        raise NetLinkError("link closed by peer")
                    self._buffer.extend(chunk)
                    continue
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                ready, _, _ = select.select([self._sock], [], [], remaining)
                if not ready:
                    return None
                chunk = self._sock.recv(RECV_BUFFER_SIZE)
                if not chunk:
                    raise NetLinkError("link closed by peer")
                self._buffer.extend(chunk)

    def _take_frame(self) -> bytes | None:
        if len(self._buffer) < FRAME_HEADER_SIZE:
            return None
        length = struct.unpack("!I", self._buffer[:FRAME_HEADER_SIZE])[0]
        if length > MAX_LINK_FRAME:
            raise NetLinkError("received frame exceeds link limit")
        total = FRAME_HEADER_SIZE + length
        if len(self._buffer) < total:
            return None
        frame = bytes(self._buffer[FRAME_HEADER_SIZE:total])
        del self._buffer[:total]
        return frame

    def close(self, timeout: float | None = None) -> None:
        if self._is_closed:
            return
        with suppress(OSError):
            self._sock.shutdown(socket.SHUT_RDWR)
        with suppress(OSError):
            self._sock.close()
        self._is_closed = True


def listen_unix(path: str | Path, backlog: int = 2) -> socket.socket:
    """创建 Unix 域监听套接字."""
    Path(path).unlink(missing_ok=True)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.bind(str(path))
    sock.listen(backlog)
    return sock
