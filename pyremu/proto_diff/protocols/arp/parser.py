# SPDX-LICENSE-IDENTIFIER: MIT
"""ARP 报文解析."""

from __future__ import annotations

from pyremu.proto_diff.protocols.schema import parse_named_layer

ETH_HEADER_LEN = 14


def parse_arp(frame: bytes) -> tuple[dict | None, str]:
    """解析位于以太网头之后的 ARP 报文."""
    return parse_named_layer(
        "arp",
        frame,
        ETH_HEADER_LEN,
        len(frame),
    )
