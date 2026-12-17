# SPDX-LICENSE-IDENTIFIER: MIT
"""目标侧 TCP 监听、连接独占与协议适配."""

from __future__ import annotations

from contextlib import suppress
import os
import select
import socket
import threading

from pyremu.debug.remote.service import DebugService
from pyremu.sock.rdp.adapter import ProtocolAdapter
from pyremu.sock.rdp.private.consts import RECV_CHUNK_BYTES
from pyremu.sock.tcp import listen_tcp

WAKE_BYTE = b"x"


class DebugServer:
    """在本地端口上提供调试查询服务; 协议由适配器决定."""

    def __init__(
        self,
        service: DebugService,
        adapter: ProtocolAdapter,
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        self._service = service
        self._adapter = adapter
        self._host = host
        self._port = port
        self._listener: socket.socket | None = None
        self._connection: socket.socket | None = None
        self._wake_r = -1
        self._wake_w = -1
        self._event = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        return self._port

    def start(self) -> int:
        """启动监听并返回实际端口."""
        self._listener = listen_tcp(self._host, self._port)
        self._port = int(self._listener.getsockname()[1])
        self._wake_r, self._wake_w = os.pipe()
        self._thread = threading.Thread(
            target=self._serve,
            name="remote-debug-server",
            daemon=True,
        )
        self._thread.start()
        return self._port

    def stop(self) -> None:
        self._event.set()
        if self._wake_w >= 0:
            with suppress(OSError):
                os.write(self._wake_w, WAKE_BYTE)
        connection = self._connection
        if connection is not None:
            with suppress(OSError):
                connection.shutdown(socket.SHUT_RDWR)
        if self._listener is not None:
            with suppress(OSError):
                self._listener.close()
            self._listener = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        for fd in (self._wake_r, self._wake_w):
            if fd >= 0:
                with suppress(OSError):
                    os.close(fd)
        self._wake_r = self._wake_w = -1

    def _serve(self) -> None:
        while not self._event.is_set():
            listener = self._listener
            if listener is None:
                return
            try:
                readable, _, _ = select.select(
                    [listener, self._wake_r],
                    [],
                    [],
                )
            except OSError, ValueError:
                return
            if self._wake_r in readable:
                return
            if listener not in readable:
                continue
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            self._connection = connection
            with connection:
                self._handle_connection(connection)
            self._connection = None

    def _handle_connection(self, connection: socket.socket) -> None:
        self._adapter.on_connect()
        try:
            while not self._event.is_set():
                try:
                    chunk = connection.recv(RECV_CHUNK_BYTES)
                except OSError:
                    return
                if not chunk:
                    return
                for request in self._adapter.feed(chunk):
                    if not hasattr(request, "op"):
                        continue
                    response = self._service.handle(request)
                    connection.sendall(self._adapter.encode(response))
        except OSError:
            return
        finally:
            self._adapter.on_close()


__all__ = ["DebugServer"]
