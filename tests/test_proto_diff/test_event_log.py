"""事件日志的用例."""

from __future__ import annotations

import gzip
from pathlib import Path

import pytest

from pyremu.proto_diff import cli
from pyremu.proto_diff.event_log import (
    EventLog,
    EventLogWriter,
    FeedbackRecord,
    FrameRecord,
    LogFormatError,
    read_log,
    ReplaySource,
    validate_log,
)


def test_event_log_roundtrip(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl.gz"
    writer = EventLogWriter(
        path,
        run_id="run-1",
        variant="linux",
        capture="meta",
    )
    writer.write(
        FrameRecord(
            direction="a->b",
            frame=1,
            action="pass",
            input={"length": 1, "status": "ok"},
            output={"length": 1, "status": "ok"},
        )
    )
    writer.close()
    assert path.read_bytes()[:2] == b"\x1f\x8b"
    with gzip.open(path, "rt", encoding="utf-8") as stream:
        lines = stream.read().splitlines()
    assert len(lines) == 3

    log = read_log(path)
    assert log.header["run_id"] == "run-1"
    assert log.header["v"] == 1
    assert log.frames[0].seq == 1
    assert log.frames[0].action == "pass"
    assert log.footer["records"] == 1


def test_validate_rejects_replay_across_directions() -> None:
    log = EventLog(
        header={"v": 1},
        frames=(
            FrameRecord(
                direction="a->b",
                frame=1,
                action="replay",
                replay=ReplaySource("b->a", 1),
                seq=1,
            ),
        ),
        footer={"records": 1, "actions": {"replay": 1}},
    )
    with pytest.raises(LogFormatError):
        validate_log(log)


def test_validate_rejects_sequence_gap() -> None:
    log = EventLog(
        header={"v": 1},
        frames=(
            FrameRecord(direction="a->b", frame=1, action="pass", seq=1),
            FrameRecord(direction="a->b", frame=2, action="pass", seq=3),
        ),
        footer={"records": 2, "actions": {"pass": 2}},
    )
    with pytest.raises(LogFormatError):
        validate_log(log)


def test_validate_accepts_duplicate_records() -> None:
    """重复投递动作与原帧共用帧序号, 校验时仍按一条自然帧计数."""
    log = EventLog(
        header={"v": 1},
        frames=(
            FrameRecord(direction="a->b", frame=1, action="duplicate", seq=1),
            FrameRecord(direction="a->b", frame=1, action="duplicate", seq=2),
            FrameRecord(direction="a->b", frame=2, action="pass", seq=3),
        ),
        footer={
            "records": 3,
            "actions": {"duplicate": 2, "pass": 1},
        },
    )
    validate_log(log)


def test_event_log_roundtrip_feedback(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl.gz"
    writer = EventLogWriter(path, run_id="run-1")
    writer.write(
        FrameRecord(
            direction="a->b",
            frame=1,
            action="pass",
            output={"status": "ok"},
        )
    )
    writer.write_feedback(
        FeedbackRecord(
            protocol="tcp",
            kind="ok_resp",
            direction="b->a",
            rule="tcp.syn",
            request_direction="a->b",
            request_frame=1,
            response_frame=1,
            fields={"ack_delta": 0},
            record_seq=1,
        )
    )
    writer.close()
    log = read_log(path)
    assert len(log.feedback) == 1
    assert log.feedback[0].seq == 1
    assert log.feedback[0].rule == "tcp.syn"
    assert log.feedback[0].fields == {"ack_delta": 0}
    assert log.footer["feedback"] == 1


def test_cli_dump_prints_feedback(tmp_path: Path, capsys) -> None:
    path = tmp_path / "events.jsonl.gz"
    writer = EventLogWriter(path, run_id="run-1")
    writer.write(
        FrameRecord(
            direction="a->b",
            frame=1,
            action="pass",
            output={"status": "ok"},
        )
    )
    writer.write_feedback(
        FeedbackRecord(
            protocol="tcp",
            kind="ok_resp",
            direction="b->a",
            rule="tcp.syn",
            record_seq=1,
        )
    )
    writer.close()

    assert cli.main(["dump", str(path)]) == 0
    output = capsys.readouterr().out
    assert '"type": "feedback"' in output
    assert '"rule": "tcp.syn"' in output
