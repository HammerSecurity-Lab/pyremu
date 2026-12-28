"""
IEEE 802.15.4 (zigbee) 协议包.
"""

from __future__ import annotations

from pyremu.proto_diff.protocols.ieee802154.fields import (
    register_fields as _register_fields,
)
from pyremu.proto_diff.protocols.ieee802154.normalizer import (
    Ieee802154Comparator,
    Ieee802154Normalizer,
)
from pyremu.proto_diff.protocols.ieee802154.parser import Ieee802154Parser
from pyremu.proto_diff.types import Comparator, FrameParser, TraceNormalizers

_register_fields()

__all__ = [
    "Ieee802154Comparator",
    "Ieee802154Normalizer",
    "Ieee802154Parser",
    "default_comparators",
    "default_frame_parser",
    "default_normalizers",
]


def default_frame_parser() -> FrameParser:
    return Ieee802154Parser()


def default_normalizers() -> TraceNormalizers:
    return (Ieee802154Normalizer(),)


def default_comparators() -> dict[str, Comparator]:
    return {"ieee802154": Ieee802154Comparator()}
