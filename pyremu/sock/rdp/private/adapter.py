# SPDX-LICENSE-IDENTIFIER: MIT
"""私有调试协议的适配器: 长度前缀帧承载 JSON."""

from __future__ import annotations

from pyremu.sock.rdp.msg import Pause, Request, Response, StopEvent
from pyremu.sock.rdp.private.codec import (
    decode_next,
    decode_request,
    encode_response,
)
from pyremu.sock.rdp.private.consts import VERSION


class PrivateAdapter:
    """私有协议适配器."""

    name = "private"
    version = VERSION
    capabilities = frozenset({"status", "console", "stack"})

    def __init__(self) -> None:
        self._buffer = bytearray()

    def on_connect(self) -> None:
        self._buffer.clear()

    def on_close(self) -> None:
        self._buffer.clear()

    def feed(self, data: bytes) -> list[Request | Pause]:
        self._buffer.extend(data)
        requests: list[Request | Pause] = []
        while True:
            payload = decode_next(self._buffer)
            if payload is None:
                return requests
            requests.append(decode_request(payload))

    def encode(self, item: Response | StopEvent) -> bytes:
        if not isinstance(item, Response):
            raise TypeError("私有协议只编码响应")
        return encode_response(item)


__all__ = ["PrivateAdapter"]
