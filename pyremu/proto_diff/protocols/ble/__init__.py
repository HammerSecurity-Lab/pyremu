"""蓝牙低功耗协议栈: HCI ACL 与 L2CAP."""

from __future__ import annotations

from pyremu.proto_diff.protocols.ble.comparator import L2capComparator
from pyremu.proto_diff.protocols.ble.consts import HCI_TUNNEL_ETHERTYPE
from pyremu.proto_diff.protocols.ble.controller import (
    acl_packet,
    command,
    HCI_ACL,
    HCI_COMMAND,
    HCI_EVENT,
    MinimalController,
)
from pyremu.proto_diff.protocols.ble.endpoint import (
    TunnelEndpoint,
    TunnelEndpointConfig,
)
from pyremu.proto_diff.protocols.ble.fields import (
    register_fields as _register_fields,
)
from pyremu.proto_diff.protocols.ble.fragment import (
    L2capMessage,
    L2capReassembler,
)
from pyremu.proto_diff.protocols.ble.normalizer import L2capNormalizer
from pyremu.proto_diff.protocols.ble.parser import BleParser
from pyremu.proto_diff.protocols.ble.semantics import L2capSemanticModel
from pyremu.proto_diff.protocols.ble.tunnel import (
    build_frame,
    HciTunnelParser,
    is_tunnel_frame,
    tunnel_payload,
)
from pyremu.proto_diff.semantics import SemanticTraceNormalizer
from pyremu.proto_diff.types import (
    Comparator,
    FrameParser,
    TraceNormalizers,
)

_register_fields()


def default_frame_parser() -> FrameParser:
    """返回裸 HCI 帧解析器."""
    return BleParser()


def default_tunnel_parser() -> FrameParser:
    """返回 HCI-over-Ethernet 隧道解析器."""
    return HciTunnelParser()


def default_normalizers() -> TraceNormalizers:
    """返回 L2CAP 的归一化器."""
    return (L2capNormalizer(),)


def default_comparators() -> dict[str, Comparator]:
    """返回 L2CAP 的语义比较器."""
    return {"l2cap": L2capComparator()}


def default_semantic_model(
    timeout_ms: int | None = None,
) -> L2capSemanticModel:
    """返回 L2CAP 信令的语义模型."""
    return L2capSemanticModel(timeout_ms)


def default_semantic_normalizers(
    timeout_ms: int | None = None,
) -> TraceNormalizers:
    """返回 L2CAP 语义反馈轨迹的归一化器."""
    return (SemanticTraceNormalizer(L2capSemanticModel, timeout_ms),)


__all__ = [
    "HCI_ACL",
    "HCI_COMMAND",
    "HCI_EVENT",
    "HCI_TUNNEL_ETHERTYPE",
    "BleParser",
    "HciTunnelParser",
    "is_tunnel_frame",
    "L2capComparator",
    "L2capMessage",
    "L2capNormalizer",
    "L2capReassembler",
    "L2capSemanticModel",
    "MinimalController",
    "TunnelEndpoint",
    "TunnelEndpointConfig",
    "acl_packet",
    "build_frame",
    "command",
    "default_comparators",
    "default_frame_parser",
    "default_normalizers",
    "default_semantic_model",
    "default_semantic_normalizers",
    "default_tunnel_parser",
    "tunnel_payload",
]
