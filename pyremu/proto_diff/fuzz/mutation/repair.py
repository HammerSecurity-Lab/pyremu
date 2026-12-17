"""字段变异的依赖恢复入口."""

from __future__ import annotations

from pyremu.proto_diff.consts import ETH_HEADER_LEN
from pyremu.proto_diff.protocols.eth.repair import (
    repair_ethernet_dependencies,
)
from pyremu.proto_diff.protocols.schema import repair_protocol_chain

_ETH_FIELD_PREFIXES = frozenset(
    ("eth", "ipv4", "ipv6", "tcp", "udp", "icmp", "icmpv6", "arp")
)
_HCI_TUNNEL_ETHERTYPE = 0x88B5


def repair_dependencies(
    field: str,
    original: bytes,
    frame: bytes,
) -> bytes:
    """按协议定义重算派生长度字段并修复 Ethernet 依赖与校验和."""
    root = _mutation_root(field, frame)
    repaired = frame
    if root is not None:
        repaired = repair_protocol_chain(root, repaired)
    if root == "ethernet":
        repaired = repair_ethernet_dependencies(original, repaired)
    return repaired


def _mutation_root(field: str, frame: bytes) -> str | None:
    """按字段前缀与帧格式给出协议定义链的根协议名."""
    prefix = field.partition(".")[0]
    if prefix == "frame":
        return "ethernet"
    if prefix in _ETH_FIELD_PREFIXES:
        return "ethernet"
    if prefix in ("hci", "l2cap"):
        if (
            len(frame) >= ETH_HEADER_LEN
            and int.from_bytes(frame[12:14], "big") == _HCI_TUNNEL_ETHERTYPE
        ):
            return "ble_tunnel"
        return "hci"
    if prefix == "ieee802154":
        return "ieee802154"
    return None


__all__ = ["repair_dependencies"]
