#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
"""Broker 的运行期统计指标."""

from __future__ import annotations

from dataclasses import dataclass, field

from pyremu.proto_diff.event_log import FrameRecord
from pyremu.proto_diff.fuzz.outcome import parse_outcome
from pyremu.proto_diff.ops import Action
from pyremu.proto_diff.semantics import SemanticFeedback
from pyremu.utils.math import quantile

# 位置种类超过该值时只输出 corrupt 的子操作计数.
CORRUPT_POSITION_LIMIT = 8


@dataclass
class BrokerMetrics:
    """Broker 运行期的帧数、字节数与动作统计."""

    frames_in: int = 0
    bytes_in: int = 0
    frames_out: int = 0
    bytes_out: int = 0
    actions: dict[str, int] = field(default_factory=dict)
    directions: dict[str, int] = field(default_factory=dict)
    _latencies_ms: list[int] = field(default_factory=list, repr=False)
    _corrupt_sub_operations: dict[str, int] = field(default_factory=dict)
    _corrupt_positions: dict[str, int] = field(default_factory=dict)
    feedback: dict[str, int] = field(default_factory=dict)
    parse_status: dict[str, int] = field(default_factory=dict)
    corrupt_parse_status: dict[str, int] = field(default_factory=dict)

    def add_incoming(self, source: str, size: int) -> None:
        self.frames_in += 1
        self.bytes_in += size
        self.directions[source] = self.directions.get(source, 0) + 1

    def add_record(self, record: FrameRecord) -> None:
        self.actions[record.action] = self.actions.get(record.action, 0) + 1
        if record.action == Action.CORRUPT:
            self._add_corrupt(record)
        outcome = parse_outcome(record.output)
        if outcome is not None:
            status = outcome.status
            self.parse_status[status] = self.parse_status.get(status, 0) + 1
            if record.action == Action.CORRUPT:
                self.corrupt_parse_status[status] = (
                    self.corrupt_parse_status.get(status, 0) + 1
                )
        latency = record.released_ms - record.received_ms
        if record.received_ms > 0 and latency >= 0:
            self._latencies_ms.append(latency)

    def _add_corrupt(self, record: FrameRecord) -> None:
        for patch in record.patches:
            operation = patch.operation or "unknown"
            self._corrupt_sub_operations[operation] = (
                self._corrupt_sub_operations.get(operation, 0) + 1
            )
            position = f"offset={patch.offset},delete={patch.delete}"
            self._corrupt_positions[position] = (
                self._corrupt_positions.get(position, 0) + 1
            )

    def add_feedback(self, feedback: SemanticFeedback) -> None:
        key = feedback.kind.value
        self.feedback[key] = self.feedback.get(key, 0) + 1

    def add_forwarded(self, size: int) -> None:
        self.frames_out += 1
        self.bytes_out += size

    def to_json(self) -> dict:
        latencies = sorted(self._latencies_ms)
        if latencies:
            latency = {
                "count": len(latencies),
                "min_ms": latencies[0],
                "max_ms": latencies[-1],
                "avg_ms": round(sum(latencies) / len(latencies), 3),
                "p50_ms": quantile(latencies, 0.5),
                "p95_ms": quantile(latencies, 0.95),
            }
        else:
            latency = {
                "count": 0,
                "min_ms": 0,
                "max_ms": 0,
                "avg_ms": 0,
                "p50_ms": 0,
                "p95_ms": 0,
            }
        actions: dict[str, int | dict[str, int]] = {
            action.value: 0 for action in Action
        }
        actions.update(self.actions)
        actions["corrupt"] = dict(sorted(self._corrupt_sub_operations.items()))
        result = {
            "frames_in": self.frames_in,
            "bytes_in": self.bytes_in,
            "frames_out": self.frames_out,
            "bytes_out": self.bytes_out,
            "actions": dict(sorted(actions.items())),
            "directions": dict(sorted(self.directions.items())),
            "feedback": dict(sorted(self.feedback.items())),
            "parse_status": dict(sorted(self.parse_status.items())),
            "latency": latency,
        }
        if self.corrupt_parse_status:
            result["corrupt_parse_status"] = dict(
                sorted(self.corrupt_parse_status.items())
            )
        if (
            self._corrupt_positions
            and len(self._corrupt_positions) <= CORRUPT_POSITION_LIMIT
        ):
            result["corrupt_positions"] = dict(
                sorted(self._corrupt_positions.items())
            )
        return result
