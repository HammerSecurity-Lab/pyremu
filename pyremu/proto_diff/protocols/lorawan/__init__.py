"""LoRaWAN 协议包."""

from __future__ import annotations

from pyremu.proto_diff.compare import Comparator
from pyremu.proto_diff.packet import FrameParser
from pyremu.proto_diff.protocols.lorawan.normalizer import (
    LorawanComparator,
    LorawanNormalizer,
)
from pyremu.proto_diff.protocols.lorawan.parser import LorawanParser
from pyremu.proto_diff.trace import TraceNormalizer

__all__ = [
    "LorawanComparator",
    "LorawanNormalizer",
    "LorawanParser",
    "default_comparators",
    "default_frame_parser",
    "default_normalizers",
]


def default_frame_parser() -> FrameParser:
    return LorawanParser()


def default_normalizers() -> tuple[TraceNormalizer, ...]:
    return (LorawanNormalizer(),)


def default_comparators() -> dict[str, Comparator]:
    return {"lorawan": LorawanComparator()}
