"""字段变异的依赖恢复入口."""

from __future__ import annotations

from pyremu.proto_diff.fuzz.fields import field_root
from pyremu.proto_diff.protocols.eth.repair import (
    repair_ethernet_dependencies,
)
from pyremu.proto_diff.protocols.schema import repair_protocol_chain


def repair_dependencies(
    field: str,
    original: bytes,
    frame: bytes,
) -> bytes:
    """按协议定义重算派生长度字段并修复 Ethernet 依赖与校验和."""
    root = field_root(field, frame)
    if root is None:
        return frame
    repaired = repair_protocol_chain(root, frame)
    if root == "ethernet":
        return repair_ethernet_dependencies(original, repaired)
    return repaired


__all__ = ["repair_dependencies"]
