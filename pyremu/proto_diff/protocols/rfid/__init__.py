"""RFID 协议包."""

from __future__ import annotations

from pyremu.proto_diff.protocols.rfid.normalizer import (
    RfidComparator,
    RfidNormalizer,
)
from pyremu.proto_diff.protocols.rfid.parser import RfidParser
from pyremu.proto_diff.types import Comparator, FrameParser, TraceNormalizers

__all__ = [
    "RfidComparator",
    "RfidNormalizer",
    "RfidParser",
    "default_comparators",
    "default_frame_parser",
    "default_normalizers",
]


def default_frame_parser() -> FrameParser:
    return RfidParser()


def default_normalizers() -> TraceNormalizers:
    return (RfidNormalizer(),)


def default_comparators() -> dict[str, Comparator]:
    return {"rfid": RfidComparator()}
