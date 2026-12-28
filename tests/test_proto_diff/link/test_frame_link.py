"""帧级动作的用例."""

from __future__ import annotations

import pytest

from pyremu.proto_diff.event_log import ReplaySource
from pyremu.proto_diff.link import (
    Action,
    apply_patches,
    FrameEvent,
    FrameSchedule,
)
from pyremu.proto_diff.ops import (
    Patch,
)
from pyremu.proto_diff.protocols.tcp.frames import tcp_frame
from tests.test_proto_diff.helpers import make_link, TCP_ACK


def test_frame_link_applies_five_actions() -> None:
    patch = Patch(offset=14 + 20 + 20 + 1, delete=1, insert=b"Z")
    schedule = FrameSchedule(
        events={
            ("a->b", 1): FrameEvent("a->b", 1, Action.DROP),
            ("a->b", 2): FrameEvent(
                "a->b", 2, Action.CORRUPT, patches=(patch,)
            ),
            ("a->b", 3): FrameEvent("a->b", 3, Action.DELAY, delay_ms=5),
            ("a->b", 4): FrameEvent(
                "a->b",
                4,
                Action.REPLAY,
                replay=ReplaySource("a->b", 2),
            ),
        }
    )
    link = make_link(schedule)
    frame = tcp_frame(1, 1, 0x18, b"abcd")
    records = link.receive("a", frame, 0)
    assert [item.action for item in records] == ["drop"]
    assert records[0].output is None
    records = link.receive("a", frame, 1)
    assert records[0].action == "corrupt"
    assert records[0].patches == (patch,)
    records = link.receive("a", frame, 2)
    assert records[0].action == "delay"
    assert records[0].released_ms == 8
    records = link.receive("a", frame, 3)
    assert [item.action for item in records] == ["pass", "replay"]
    assert records[1].replay == ReplaySource("a->b", 2)

    deliveries = link.advance(100)
    assert len(deliveries) == 4
    assert link.view().dropped == 1
    assert link.unfired() == ()


def test_frame_link_reports_unfired_event() -> None:
    schedule = FrameSchedule(
        events={("a->b", 2): FrameEvent("a->b", 2, Action.DROP)}
    )
    link = make_link(schedule)
    link.receive("a", tcp_frame(1, 1, TCP_ACK), 0)
    assert link.unfired() == (
        {"direction": "a->b", "frame": 2, "action": "drop"},
    )


def test_replay_rejects_missing_source() -> None:
    schedule = FrameSchedule(
        events={
            ("a->b", 1): FrameEvent(
                "a->b",
                1,
                Action.REPLAY,
                replay=ReplaySource("a->b", 9),
            )
        }
    )
    link = make_link(schedule)
    with pytest.raises(ValueError):
        link.receive("a", tcp_frame(1, 1, TCP_ACK), 0)


def test_schedule_rejects_replay_across_directions() -> None:
    with pytest.raises(ValueError):
        FrameSchedule.from_dict(
            {
                "version": 1,
                "events": [
                    {
                        "direction": "a->b",
                        "frame": 1,
                        "action": "replay",
                        "replay": {"direction": "b->a", "frame": 1},
                    }
                ],
            }
        )


def test_schedule_rejects_patches_on_non_corrupt_action() -> None:
    with pytest.raises(ValueError):
        FrameSchedule.from_dict(
            {
                "version": 1,
                "events": [
                    {
                        "direction": "a->b",
                        "frame": 1,
                        "action": "pass",
                        "patches": [{"offset": 0, "insert": "00"}],
                    }
                ],
            }
        )


def test_apply_patches_checks_expected_bytes() -> None:
    frame = b"abcdef"
    assert apply_patches(frame, (Patch(2, 2, b"XY", b"cd"),)) == b"abXYef"
    with pytest.raises(ValueError):
        apply_patches(frame, (Patch(2, 2, b"XY", b"zz"),))


def test_capture_event_includes_payload() -> None:
    schedule = FrameSchedule(
        events={("a->b", 1): FrameEvent("a->b", 1, Action.DROP)},
        capture="event",
    )
    link = make_link(schedule)
    records = link.receive("a", tcp_frame(1, 1, TCP_ACK), 0)
    assert "payload_b64" in records[0].input
