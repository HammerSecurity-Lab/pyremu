"""UDP 轨迹的比较."""

from __future__ import annotations

from pyremu.proto_diff.differential.compare import StrictComparator


class UdpComparator(StrictComparator):
    """UDP 没有分段与确认语义, 逐事件比较即可."""

    def __init__(self) -> None:
        super().__init__("udp")
