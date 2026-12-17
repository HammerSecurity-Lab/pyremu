"""ICMP 的解析、归一化与比较."""

from __future__ import annotations

from pyremu.proto_diff.protocols.icmp.comparator import (
    IcmpComparator,
    Icmpv6Comparator,
)
from pyremu.proto_diff.protocols.icmp.fields import (
    register_fields as _register_fields,
)
from pyremu.proto_diff.protocols.icmp.normalizer import (
    IcmpNormalizer,
    Icmpv6Normalizer,
)
from pyremu.proto_diff.protocols.icmp.parser import (
    IcmpParser,
    Icmpv6Parser,
)
from pyremu.proto_diff.protocols.icmp.semantics import (
    IcmpSemanticModel,
    Icmpv6SemanticModel,
)

_register_fields()

__all__ = [
    "IcmpComparator",
    "IcmpNormalizer",
    "IcmpParser",
    "IcmpSemanticModel",
    "Icmpv6Comparator",
    "Icmpv6Normalizer",
    "Icmpv6Parser",
    "Icmpv6SemanticModel",
]
