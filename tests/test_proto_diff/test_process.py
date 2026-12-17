# SPDX-LICENSE-IDENTIFIER: MIT
"""端点子进程的就绪与完成事件."""

from __future__ import annotations

import time

from bsp.trig_proto.process import EndpointProcess


def test_ready_wait_returns_on_early_exit(tmp_path) -> None:
    """端点未输出就绪标记便退出时, 等待立即返回, 不耗尽整体超时."""
    endpoint = EndpointProcess.from_command(
        "tx",
        ["/bin/sh", "-c", "exit 1"],
        tmp_path / "tx.log",
        1,
    )
    try:
        started = time.monotonic()
        assert not endpoint.wait_ready(5.0)
        assert time.monotonic() - started < 1.0
        assert not endpoint.wait_complete(5.0)
        assert endpoint.wait_exit(2.0)
    finally:
        endpoint.stop()


def test_ready_wait_returns_on_crash_marker(tmp_path) -> None:
    """等待就绪标记期间出现内核崩溃标记时立即返回."""
    script = (
        "printf '[    1.000] Kernel panic - not syncing: test\n'; exec sleep 5"
    )
    endpoint = EndpointProcess.from_command(
        "tx",
        ["/bin/sh", "-c", script],
        tmp_path / "tx.log",
        1,
    )
    try:
        started = time.monotonic()
        assert not endpoint.wait_ready(5.0)
        assert time.monotonic() - started < 1.5
        assert endpoint.crash_info is not None
    finally:
        endpoint.stop()


def test_crash_marker_is_detected_during_output(tmp_path) -> None:
    script = (
        "printf '[    1.000] Kernel panic - not syncing: test\n'; "
        "printf '[    1.001] Call Trace:\n'; "
        "printf '[    1.002] [<ffffffff80001234>] net_rx_action+0x10/0x20\n'; "
        "exit 0"
    )
    endpoint = EndpointProcess.from_command(
        "tx",
        ["/bin/sh", "-c", script],
        tmp_path / "tx.log",
        1,
    )
    try:
        assert endpoint.wait_exit(2.0)
        info = endpoint.crash_info
        assert info is not None
        assert info.marker == "Kernel panic"
        assert any("net_rx_action" in line for line in info.call_trace)
    finally:
        endpoint.stop()
