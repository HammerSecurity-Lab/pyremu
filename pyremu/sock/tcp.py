# SPDX-LICENSE-IDENTIFIER: MIT
"""TCP 监听与连接.

本模块只处理套接字与超时, 不解释帧, 不承载调试语义.
"""

from __future__ import annotations

import socket

DEFAULT_HOST = "127.0.0.1"
DEFAULT_BACKLOG = 1


def listen_tcp(
    host: str = DEFAULT_HOST,
    port: int = 0,
    backlog: int = DEFAULT_BACKLOG,
) -> socket.socket:
    """建立 TCP 监听套接字; 端口取 0 时由内核分配."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((host, port))
    listener.listen(backlog)
    return listener


def connect_tcp(
    host: str,
    port: int,
    timeout: float = 5.0,
) -> socket.socket:
    """连接 TCP 服务端, 超时以秒计."""
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    return sock


def allocate_port(host: str = DEFAULT_HOST) -> int:
    """向内核申请一个空闲 TCP 端口并立即释放."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


__all__ = [
    "DEFAULT_BACKLOG",
    "DEFAULT_HOST",
    "allocate_port",
    "connect_tcp",
    "listen_tcp",
]
