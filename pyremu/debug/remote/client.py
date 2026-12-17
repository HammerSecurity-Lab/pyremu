# SPDX-LICENSE-IDENTIFIER: MIT
"""查询服务客户端: 每次请求建立一条连接并读取一个响应."""

from __future__ import annotations

from pyremu.sock.rdp.msg import Request, Response
from pyremu.sock.rdp.private.codec import (
    decode_next,
    decode_response,
    encode_request,
)
from pyremu.sock.rdp.private.consts import RECV_CHUNK_BYTES
from pyremu.sock.tcp import connect_tcp


class QueryClient:
    """指向一个查询服务地址的客户端."""

    def __init__(
        self,
        host: str,
        port: int,
        timeout: float = 5.0,
    ) -> None:
        self._host = host
        self._port = port
        self._timeout = timeout

    def request(self, request: Request) -> Response:
        """发送一次请求并返回响应."""
        with connect_tcp(
            self._host,
            self._port,
            timeout=self._timeout,
        ) as sock:
            sock.sendall(encode_request(request))
            buffer = bytearray()
            while True:
                payload = decode_next(buffer)
                if payload is not None:
                    return decode_response(payload)
                chunk = sock.recv(RECV_CHUNK_BYTES)
                if not chunk:
                    raise ConnectionError("query service closed the connection")
                buffer.extend(chunk)


__all__ = ["QueryClient"]
