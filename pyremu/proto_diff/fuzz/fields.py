"""字段路径到帧内字节区间的注册表.

具体协议包在导入时注册自己的字段; 变异器只按字段路径查找.
"""

from __future__ import annotations

from collections.abc import Callable

Span = tuple[int, int]
Locator = Callable[[bytes], Span | None]

FIELD_LOCATORS: dict[str, Locator] = {}

# 目标协议到字段前缀的映射; 用于只变异被测协议的字段.
PROTOCOL_FIELD_PREFIXES: dict[str, tuple[str, ...]] = {
    "eth": ("eth",),
    "ipv4": ("ipv4",),
    "ipv6": ("ipv6",),
    "tcp": ("tcp",),
    "udp": ("udp",),
    "icmp": ("icmp",),
    "icmpv6": ("icmpv6",),
    "arp": ("arp",),
    "hci": ("hci",),
    "l2cap": ("l2cap",),
    "ieee802154": ("ieee802154",),
}
TARGET_PROTOCOLS = tuple(PROTOCOL_FIELD_PREFIXES)


def register_field(path: str, locator: Locator) -> None:
    """登记一个字段路径; 重复登记以最后一次为准."""
    FIELD_LOCATORS[path] = locator


def field_locator(path: str) -> Locator | None:
    return FIELD_LOCATORS.get(path)


def protocol_fields(protocol: str) -> tuple[str, ...]:
    """返回某个协议已登记的全部字段路径."""
    prefixes = PROTOCOL_FIELD_PREFIXES.get(protocol)
    if prefixes is None:
        raise ValueError(f"未知目标协议: {protocol}")
    prefixes_with_dot = tuple(f"{prefix}." for prefix in prefixes)
    fields = tuple(
        sorted(
            path
            for path in FIELD_LOCATORS
            if path.startswith(prefixes_with_dot)
        )
    )
    if not fields:
        raise ValueError(f"协议没有登记可变异字段: {protocol}")
    return fields


# 协议无关的整帧与首部字段.
register_field("frame.raw", lambda frame: (0, len(frame)))
