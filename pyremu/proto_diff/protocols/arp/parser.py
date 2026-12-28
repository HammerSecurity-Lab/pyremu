# SPDX-LICENSE-IDENTIFIER: MIT
"""ARP 报文解析."""

from __future__ import annotations

from pyremu.proto_diff.consts import ETH_HEADER_LEN
from pyremu.proto_diff.protocols.schema import parse_named_layer
from pyremu.proto_diff.types import TransportParseResult


def parse_arp(frame: bytes) -> TransportParseResult:
    """解析位于以太网头之后的 ARP 报文."""
    return parse_named_layer(
        "arp",
        frame,
        ETH_HEADER_LEN,
        len(frame),
    )
