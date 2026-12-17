"""TCP 的解析、归一化与比较."""

from __future__ import annotations

from pyremu.proto_diff.protocols.tcp.comparator import TcpComparator
from pyremu.proto_diff.protocols.tcp.fields import (
    register_fields as _register_fields,
)
from pyremu.proto_diff.protocols.tcp.normalizer import TcpNormalizer
from pyremu.proto_diff.protocols.tcp.parser import (
    tcp_from_meta,
    TcpParser,
)
from pyremu.proto_diff.protocols.tcp.semantics import TcpSemanticModel

_register_fields()

__all__ = [
    "TcpComparator",
    "TcpNormalizer",
    "TcpParser",
    "TcpSemanticModel",
    "tcp_from_meta",
]
