# SPDX-LICENSE-IDENTIFIER: MIT
"""Broker 的端点连接、读线程与监听资源管理."""

from __future__ import annotations

from contextlib import suppress
import os
from pathlib import Path
import queue
import selectors
import threading
import time

from pyremu.basic_types import StrValues
from pyremu.sock.errors import NetLinkError
from pyremu.sock.net_link import listen_unix, NetLink, SocketNetLink
from pyremu.utils.tick import monotonic_ms


class BrokerConnections:
    """Broker 的端点连接、读线程与监听资源."""

    def __init__(
        self,
        names: StrValues,
        provided_links: dict[str, NetLink] | None = None,
    ) -> None:
        self.names = names
        self.provided_links = provided_links
        self.stop = threading.Event()
        self.incoming: queue.Queue = queue.Queue()
        self.links: dict[str, NetLink] = {}
        self._readers_done = 0
        self._reader_lock = threading.Lock()
        self._reader_threads: list[threading.Thread] = []
        self._connection_cond = threading.Condition()
        self._listener = None
        self._selector: selectors.DefaultSelector | None = None
        self._wake_r = -1
        self._wake_w = -1

    def listen(self, socket_path: Path | None) -> None:
        if socket_path is None:
            raise ValueError("未提供链路时须给出 broker 套接字路径")
        listener = listen_unix(socket_path)
        self._wake_r, self._wake_w = os.pipe()
        selector = selectors.DefaultSelector()
        selector.register(listener, selectors.EVENT_READ)
        selector.register(self._wake_r, selectors.EVENT_READ)
        self._selector = selector
        self._listener = listener

    def open(self) -> dict[str, NetLink] | None:
        if self.provided_links is not None:
            links = self.provided_links
            for name, link in links.items():
                self._register_link(name, link)
            return links
        links: dict[str, NetLink] = {}
        for name in self.names:
            connection = self._accept()
            if connection is None:
                for link in links.values():
                    link.close()
                return None
            link = SocketNetLink(sock=connection)
            links[name] = link
            self._register_link(name, link)
        return links

    def _register_link(self, name: str, link: NetLink) -> None:
        with self._connection_cond:
            self.links[name] = link
            self._connection_cond.notify_all()
        reader = threading.Thread(
            target=self._read_loop,
            args=(name, link),
            name=f"proto-diff-{name}",
            daemon=True,
        )
        self._reader_threads.append(reader)
        reader.start()

    def _accept(self):
        while not self.stop.is_set():
            selector = self._selector
            if selector is None:
                return None
            for key, _ in selector.select():
                if key.fileobj == self._wake_r:
                    return None
                if key.fileobj is not self._listener:
                    continue
                with suppress(OSError):
                    connection, _ = self._listener.accept()
                    return connection
                return None
        return None

    def _read_loop(self, name: str, link: NetLink) -> None:
        while not self.stop.is_set():
            try:
                frame = link.receive(None)
            except ConnectionError, OSError, NetLinkError, ValueError:
                break
            if frame is not None:
                self.incoming.put((name, frame, monotonic_ms()))
        with self._reader_lock:
            self._readers_done += 1
        self.incoming.put(None)

    def connected(self) -> StrValues:
        return tuple(self.links)

    def wait_connected(
        self,
        names: StrValues,
        timeout_s: float,
    ) -> bool:
        deadline = time.monotonic() + timeout_s
        with self._connection_cond:
            while not set(names) <= set(self.links):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._connection_cond.wait(remaining)
        return True

    def all_readers_done(self, reader_count: int) -> bool:
        with self._reader_lock:
            return self._readers_done == reader_count

    def signal_stop(self) -> None:
        self.stop.set()
        self.incoming.put(None)
        with self._connection_cond:
            self._connection_cond.notify_all()
        if self._wake_w >= 0:
            with suppress(OSError):
                os.write(self._wake_w, b"x")
        if self._listener is not None:
            self._listener.close()

    def close_links(self, timeout_s: float) -> None:
        errors: list[BaseException] = []
        for link in list(self.links.values()):
            try:
                link.close(timeout_s)
            except BaseException as exc:
                errors.append(exc)
        if errors:
            raise errors[0]

    def join_readers(self, timeout_s: float = 2.0) -> None:
        for reader in self._reader_threads:
            reader.join(timeout=timeout_s)

    def close_resources(self) -> None:
        if self._selector is not None:
            self._selector.close()
            self._selector = None
        for fd in (self._wake_r, self._wake_w):
            if fd >= 0:
                with suppress(OSError):
                    os.close(fd)
        self._wake_r = self._wake_w = -1
