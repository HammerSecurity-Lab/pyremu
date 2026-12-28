"""以太网协议栈: Ethernet + IPv4/IPv6 + TCP/UDP."""

from __future__ import annotations

from pyremu.proto_diff.differential.compare import StrictComparator
from pyremu.proto_diff.protocols.arp import (
    ArpComparator,
    ArpNormalizer,
    ArpSemanticModel,
)
from pyremu.proto_diff.protocols.eth.fields import (
    register_fields as _register_fields,
)
from pyremu.proto_diff.protocols.eth.fragment import (
    Ipv4FragmentReassembler,
    Ipv6FragmentReassembler,
)
from pyremu.proto_diff.protocols.eth.integrity import PacketIntegrityModel
from pyremu.proto_diff.protocols.eth.ip_normalizer import IpNormalizer
from pyremu.proto_diff.protocols.eth.parser import EthParser
from pyremu.proto_diff.protocols.icmp import (
    IcmpComparator,
    IcmpNormalizer,
    IcmpSemanticModel,
    Icmpv6Comparator,
    Icmpv6Normalizer,
    Icmpv6SemanticModel,
)
from pyremu.proto_diff.protocols.tcp import (
    TcpComparator,
    TcpNormalizer,
    TcpSemanticModel,
)
from pyremu.proto_diff.protocols.udp import (
    UdpComparator,
    UdpNormalizer,
)
from pyremu.proto_diff.semantics import (
    CompositeSemanticModel,
    SemanticTraceNormalizer,
)
from pyremu.proto_diff.types import (
    Comparator,
    FrameParser,
    TraceNormalizers,
)

_register_fields()


def default_frame_parser() -> FrameParser:
    """返回以太网帧解析器."""
    return EthParser()


def default_normalizers() -> TraceNormalizers:
    """返回 IP、ARP、ICMP、TCP 与 UDP 的归一化器."""
    return (
        IpNormalizer(),
        ArpNormalizer(),
        IcmpNormalizer(),
        Icmpv6Normalizer(),
        TcpNormalizer(),
        UdpNormalizer(),
    )


class EthSemanticModel(CompositeSemanticModel):
    """以太网协议栈的默认语义模型集合."""

    protocol = "eth"

    def __init__(self, timeout_ms: int | None = None) -> None:
        super().__init__(
            (
                PacketIntegrityModel(),
                TcpSemanticModel(timeout_ms),
                IcmpSemanticModel(timeout_ms),
                Icmpv6SemanticModel(timeout_ms),
                ArpSemanticModel(timeout_ms),
            )
        )


def default_semantic_model(
    timeout_ms: int | None = None,
) -> EthSemanticModel:
    """返回以太网协议栈的默认语义模型."""
    return EthSemanticModel(timeout_ms)


def default_semantic_normalizers(
    timeout_ms: int | None = None,
) -> TraceNormalizers:
    """返回 ARP、TCP 与 ICMP 语义反馈轨迹的归一化器."""
    return (SemanticTraceNormalizer(EthSemanticModel, timeout_ms),)


def default_comparators() -> dict[str, Comparator]:
    """返回 IP、ARP、ICMP、TCP 与 UDP 的语义比较器."""
    return {
        "ipv4": StrictComparator("ipv4"),
        "ipv6": StrictComparator("ipv6"),
        "arp": ArpComparator(),
        "icmp": IcmpComparator(),
        "icmpv6": Icmpv6Comparator(),
        "tcp": TcpComparator(),
        "udp": UdpComparator(),
    }


__all__ = [
    "EthParser",
    "EthSemanticModel",
    "Ipv4FragmentReassembler",
    "Ipv6FragmentReassembler",
    "default_comparators",
    "default_frame_parser",
    "default_normalizers",
    "default_semantic_model",
    "default_semantic_normalizers",
]
