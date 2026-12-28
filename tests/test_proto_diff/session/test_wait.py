"""会话等待与空闲判定的用例."""

from __future__ import annotations

from pathlib import Path
import time
from types import SimpleNamespace

from bsp.trig_proto.deploy import Deployment
from bsp.trig_proto.session import RunSession
from bsp.trig_proto.types import (
    EndpointImage,
    RunConfig,
    RunPaths,
    TimeoutConfig,
    TransportConfig,
)
from pyremu.basic_types import Counter


def _session(tmp_path: Path) -> RunSession:
    image = EndpointImage(
        os="linux",
        firmware_path=tmp_path / "fw",
        kernel_path=tmp_path / "kernel",
        initrd_path=tmp_path / "initrd",
    )
    config = RunConfig(
        deployment=Deployment(image, image),
        paths=RunPaths(output=tmp_path / "out"),
        transport=TransportConfig(payload_bytes=4, mode="socket"),
        timeouts=TimeoutConfig(timeout_s=5.0, idle_timeout_s=0.05),
    )
    return RunSession(config)


def test_idle_timeout_ignores_broker_activity_without_result_progress(
    tmp_path: Path,
) -> None:
    activity = Counter()

    def pending_state() -> dict:
        return {
            "pending_incoming": 0,
            "in_flight": 0,
            "queued_bytes": 0,
            "next_wake_ms": None,
            "is_drained": True,
        }

    session = _session(tmp_path)
    session.processes = {
        "tx": SimpleNamespace(
            is_complete=False,
            is_exited=False,
            crash_info=None,
        ),
        "rx": SimpleNamespace(
            is_complete=False,
            is_exited=False,
            crash_info=None,
        ),
    }
    session.broker = SimpleNamespace(
        activity_count=activity,
        pending_state=pending_state,
    )
    started = time.monotonic()
    assert not session._wait_completion(started + 5.0)
    assert time.monotonic() - started < 0.5
    assert activity() == 0
    assert session.timed_out
    assert session._timeout_layer == "idle"
