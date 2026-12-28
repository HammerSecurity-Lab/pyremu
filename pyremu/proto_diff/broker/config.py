#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
"""Broker 的配置."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from pyremu.basic_types import StrPair
from pyremu.proto_diff.link import FrameSchedule
from pyremu.proto_diff.types import (
    FrameParser,
    SemanticModel,
)


@dataclass(frozen=True, slots=True)
class BrokerConfig:
    """Broker 的监听地址、动作表与日志参数."""

    socket_path: Path | None
    frame_parser: FrameParser
    schedule: FrameSchedule = field(
        default_factory=lambda: FrameSchedule(events={})
    )
    names: StrPair = ("a", "b")
    base_latency_ms: int = 1
    reorder_window: int = 64
    capture: str = "meta"
    log_path: Path | None = None
    variant: str = ""
    profile: str = "semantic"
    run_id: str = ""
    policy_seed: int | None = None
    # 端点名到操作系统名的映射, 写入事件日志头.
    endpoint_os: dict[str, str] = field(default_factory=dict)
    # 可选的协议语义模型, 用于在线判定应答并收集语义反馈.
    semantic_model: SemanticModel | None = None
    # 收尾时等待链路关闭的上限.
    link_close_timeout_s: float = 1.0
