"""以太网协议共享类型."""

from __future__ import annotations

from dataclasses import dataclass

from pyremu.proto_diff.types import Span


@dataclass(frozen=True)
class Ipv6Layout:
    """IPv6 扩展头解析得到的上下层位置."""

    protocol: int
    transport_start: int
    extension_span: Span | None
    fragment_span: Span | None


__all__ = ["Ipv6Layout"]
