"""UDP 的解析、归一化与比较."""

from __future__ import annotations

from pyremu.proto_diff.protocols.udp.comparator import UdpComparator
from pyremu.proto_diff.protocols.udp.fields import (
    register_fields as _register_fields,
)
from pyremu.proto_diff.protocols.udp.normalizer import UdpNormalizer
from pyremu.proto_diff.protocols.udp.parser import UdpParser

_register_fields()

__all__ = ["UdpComparator", "UdpNormalizer", "UdpParser"]
