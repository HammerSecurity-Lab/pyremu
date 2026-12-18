"""Ethernet 与 IP 头长度及类型."""

from __future__ import annotations

from pyremu.proto_diff.consts import (
    ETH_HEADER_LEN,
    ETH_IPV4,
    ETH_IPV6,
    IPV6_HEADER_LEN,
)

__all__ = ["ETH_HEADER_LEN", "ETH_IPV4", "ETH_IPV6", "IPV6_HEADER_LEN"]
