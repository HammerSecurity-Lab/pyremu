# SPDX-LICENSE-IDENTIFIER: MIT
"""远程查询服务: 目标快照、协议适配与客户端往返."""

from __future__ import annotations

import pytest

from pyremu.debug.local.backend import LocalBackend
from pyremu.debug.remote import DebugServer, DebugService, QueryClient
from pyremu.sock.rdp.msg import Request
from pyremu.sock.rdp.private.adapter import PrivateAdapter
from pyremu.sock.rdp.private.codec import encode_request
from tests.conftest import make_test_config


def test_private_adapter_handles_split_frames() -> None:
    """请求跨两次 feed 到达时仍能解出一个请求."""
    adapter = PrivateAdapter()
    adapter.on_connect()
    request = Request("status", {})
    data = encode_request(request)
    assert adapter.feed(data[:3]) == []
    assert adapter.feed(data[3:]) == [request]


@pytest.fixture
def query_service(emu_factory):
    """已启动查询服务的模拟器与客户端, 用例结束后依次停止服务并释放模拟器."""
    emu = emu_factory(make_test_config())
    service = DebugService(LocalBackend(emu))
    server = DebugServer(service, PrivateAdapter(), port=0)
    port = server.start()
    client = QueryClient("127.0.0.1", port)
    try:
        yield emu, client
    finally:
        server.stop()


def test_query_service_round_trip(query_service) -> None:
    """客户端可读取状态、控制台与栈快照."""
    emu, client = query_service
    for byte in b"[    1.234] Kernel panic - not syncing: test\n":
        emu.peripherals["uart"].write(0, bytes([byte]))
    status = client.request(Request("status"))
    assert status.is_ok
    assert status.result is not None
    assert status.result["harts"][0]["pc"] == emu.harts[0].pc

    console = client.request(Request("console"))
    assert console.is_ok
    assert "Kernel panic" in console.result["text"]

    stack = client.request(Request("stack", {"hart": 0}))
    assert stack.is_ok
    assert stack.result["frames"][0]["pc"] == emu.harts[0].pc

    unknown = client.request(Request("missing"))
    assert not unknown.is_ok
