# SPDX-LICENSE-IDENTIFIER: MIT
"""ARP 轨迹的比较."""

from __future__ import annotations

from pyremu.proto_diff.differential.compare import StrictComparator


class ArpComparator(StrictComparator):
    """ARP 没有分段与重传语义, 逐事件比较请求与应答."""

    def __init__(self) -> None:
        super().__init__("arp")
