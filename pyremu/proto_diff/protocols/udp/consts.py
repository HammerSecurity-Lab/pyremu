# SPDX-LICENSE-IDENTIFIER: MIT
"""UDP 头长度."""

from __future__ import annotations

from pyremu.proto_diff.consts import IPPROTO_UDP, UDP_HEADER_LEN

UDP_PROTOCOL = IPPROTO_UDP

__all__ = ["UDP_HEADER_LEN", "UDP_PROTOCOL"]
