# SPDX-LICENSE-IDENTIFIER: MIT
"""协议测试 Broker 的解析器、语义模型与配置构造."""

from __future__ import annotations

from collections.abc import Callable

from bsp.trig_proto.consts import ETH_PROTOCOLS, ROLES
from bsp.trig_proto.types import RunConfig
from pyremu.proto_diff.broker import BrokerConfig
from pyremu.proto_diff.link import FrameSchedule
from pyremu.proto_diff.protocols import ble, eth, ieee802154
from pyremu.proto_diff.types import (
    FrameParser,
    SemanticModel,
)

# 协议到 Broker 帧解析器工厂的映射.
FRAME_PARSERS: dict[str, Callable[[], FrameParser]] = {
    **{name: eth.default_frame_parser for name in ETH_PROTOCOLS},
    "hci": ble.BleParser,
    "ieee802154": ieee802154.default_frame_parser,
}

# 协议到语义模型工厂的映射; 未登记的协议不收集语义反馈.
SEMANTIC_MODELS: dict[
    str,
    Callable[[int | None], SemanticModel],
] = {
    **{name: eth.default_semantic_model for name in ETH_PROTOCOLS},
    "hci": ble.default_semantic_model,
}


def build_frame_parser(protocol: str) -> FrameParser:
    """按协议选择 Broker 的帧解析器."""
    factory = FRAME_PARSERS.get(protocol)
    if factory is None:
        raise ValueError(f"未知协议: {protocol}")
    return factory()


def build_semantic_model(
    protocol: str,
    semantic_timeout_s: float,
) -> SemanticModel | None:
    factory = SEMANTIC_MODELS.get(protocol)
    if factory is None:
        return None
    timeout_ms = (
        int(semantic_timeout_s * 1000) if semantic_timeout_s > 0 else None
    )
    return factory(timeout_ms)


def build_broker_schedule(config: RunConfig) -> FrameSchedule:
    schedule = (
        FrameSchedule.load(config.transport.schedule)
        if config.transport.schedule is not None
        else FrameSchedule(events={})
    )
    if config.transport.policy is not None:
        schedule = FrameSchedule(
            events=schedule.events,
            capture=schedule.capture,
            replay_sources=schedule.replay_sources,
            policy=config.transport.policy,
        )
    return schedule


def build_broker_config(
    config: RunConfig,
    socket_path: object,
    broker_log: object,
) -> BrokerConfig:
    schedule = build_broker_schedule(config)
    deployment = config.deployment
    return BrokerConfig(
        socket_path=socket_path,
        frame_parser=build_frame_parser(config.transport.protocol),
        schedule=schedule,
        policy_seed=schedule.policy.seed if schedule.policy else None,
        names=ROLES,
        capture=config.transport.capture,
        log_path=broker_log,
        variant=f"{deployment.sender.os}->{deployment.receiver.os}",
        endpoint_os={
            "tx": deployment.sender.os,
            "rx": deployment.receiver.os,
        },
        semantic_model=build_semantic_model(
            config.transport.protocol,
            config.timeouts.semantic_timeout_s,
        ),
        reorder_window=config.transport.reorder_window,
    )


__all__ = [
    "FRAME_PARSERS",
    "SEMANTIC_MODELS",
    "build_broker_config",
    "build_broker_schedule",
    "build_frame_parser",
    "build_semantic_model",
]
