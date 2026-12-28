"""事件日志的 gzip JSON Lines 写入器."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
import gzip
import io
from pathlib import Path
import time
from typing import Any

from pyremu.basic_types import DictValues
from pyremu.proto_diff.event_log.consts import (
    CAPTURES,
    LOG_VERSION,
)
from pyremu.proto_diff.event_log.records import (
    FeedbackRecord,
    FrameRecord,
)
from pyremu.utils.txt_fmt import encode_json


@dataclass
class EventLogWriter:
    """流式写入 gzip JSON Lines."""

    path: Path
    run_id: str
    policy_seed: int | None = None
    variant: str = ""
    profile: str = "semantic"
    capture: str = "meta"
    clock: str = "host"
    endpoints: dict = field(default_factory=dict)
    _seq: int = field(default=0, init=False)
    _feedback_seq: int = field(default=0, init=False)
    _counts: Counter[str] = field(default_factory=Counter, init=False)
    _text: io.TextIOWrapper | None = field(default=None, init=False)
    _raw: Any = field(default=None, init=False)

    def __post_init__(self) -> None:
        if self.capture not in CAPTURES:
            raise ValueError(f"未知捕获模式: {self.capture}")
        raw = self.path.open("wb")
        gzip_file = gzip.GzipFile(
            filename="",
            mode="wb",
            fileobj=raw,
            compresslevel=6,
            mtime=0,
        )
        text = io.TextIOWrapper(
            gzip_file,
            encoding="utf-8",
            newline="\n",
        )
        text.write(
            encode_json(
                self._header(),
                is_sorted=True,
                is_compact=True,
            )
        )
        text.write("\n")
        text.flush()
        self._text = text
        self._raw = raw

    def _header(self) -> dict:
        header = {
            "type": "header",
            "v": LOG_VERSION,
            "run_id": self.run_id,
            "variant": self.variant,
            "profile": self.profile,
            "capture": self.capture,
            "clock": self.clock,
            "started_ms": int(time.time() * 1000),
            "endpoints": self.endpoints,
        }
        if self.policy_seed is not None:
            header["policy_seed"] = self.policy_seed
        return header

    def write(self, record: FrameRecord) -> FrameRecord:
        """写一条帧记录; 序号由本方法分配."""
        if self._text is None:
            raise RuntimeError("事件日志已关闭")
        self._seq += 1
        stored = FrameRecord(
            direction=record.direction,
            frame=record.frame,
            action=record.action,
            input=record.input,
            output=record.output,
            patches=record.patches,
            replay=record.replay,
            delay_ms=record.delay_ms,
            received_ms=record.received_ms,
            released_ms=record.released_ms,
            seq=self._seq,
        )
        self._counts[record.action] += 1
        self._text.write(
            encode_json(
                stored.to_json(),
                is_sorted=True,
                is_compact=True,
            )
        )
        self._text.write("\n")
        return stored

    def write_feedback(self, record: FeedbackRecord) -> FeedbackRecord:
        """写一条语义反馈记录; 序号由本方法分配."""
        if self._text is None:
            raise RuntimeError("事件日志已关闭")
        self._feedback_seq += 1
        stored = FeedbackRecord(
            protocol=record.protocol,
            kind=record.kind,
            direction=record.direction,
            rule=record.rule,
            request_direction=record.request_direction,
            request_frame=record.request_frame,
            response_frame=record.response_frame,
            fields=record.fields,
            record_seq=record.record_seq,
            seq=self._feedback_seq,
        )
        self._text.write(
            encode_json(
                stored.to_json(),
                is_sorted=True,
                is_compact=True,
            )
        )
        self._text.write("\n")
        return stored

    def close(
        self,
        stop_reason: str = "done",
        unfired: DictValues = (),
    ) -> None:
        if self._text is None:
            return
        footer = {
            "type": "footer",
            "records": self._seq,
            "actions": dict(sorted(self._counts.items())),
            "feedback": self._feedback_seq,
            "unfired": list(unfired),
            "stop_reason": stop_reason,
            "ended_ms": int(time.time() * 1000),
        }
        self._text.write(
            encode_json(
                footer,
                is_sorted=True,
                is_compact=True,
            )
        )
        self._text.write("\n")
        self._text.flush()
        self._text.close()
        self._raw.close()
        self._text = None
