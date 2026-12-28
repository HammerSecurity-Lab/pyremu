"""字段路径到帧内字节区间的注册表.

具体协议包在导入时注册自己的字段; 变异器只按字段路径查找.
"""

from __future__ import annotations

from collections.abc import Callable

from pyremu.basic_types import StrValues
from pyremu.proto_diff.types import Locator

FIELD_LOCATORS: dict[str, Locator] = {}
FIELD_ROOTS: dict[str, str | Callable[[bytes], str]] = {}
PROTOCOL_MATCHERS: dict[str, Callable[[bytes], bool]] = {}

# 目标协议到字段前缀的映射; 用于只变异被测协议的字段.
PROTOCOL_FIELD_PREFIXES: dict[str, StrValues] = {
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


def register_field_root(
    prefix: str,
    root: str | Callable[[bytes], str],
) -> None:
    """登记字段前缀所属协议定义链的根协议."""
    FIELD_ROOTS[prefix] = root


def register_protocol_matcher(
    protocol: str,
    matcher: Callable[[bytes], bool],
) -> None:
    """登记判定报文是否属于指定协议层的函数."""
    PROTOCOL_MATCHERS[protocol] = matcher


def field_root(field: str, frame: bytes) -> str | None:
    """按字段前缀与帧内容返回协议定义链的根协议名."""
    prefix = field.partition(".")[0]
    root = FIELD_ROOTS.get(prefix)
    if root is None:
        return None
    if isinstance(root, str):
        return root
    return root(frame)


def field_locator(path: str) -> Locator | None:
    return FIELD_LOCATORS.get(path)


def protocol_present(protocol: str, frame: bytes) -> bool:
    """判断报文中是否出现指定协议层."""
    matcher = PROTOCOL_MATCHERS.get(protocol)
    if matcher is not None and not matcher(frame):
        return False
    prefixes = PROTOCOL_FIELD_PREFIXES.get(protocol, (protocol,))
    prefixes_with_dot = tuple(f"{prefix}." for prefix in prefixes)
    return any(
        locator(frame) is not None
        for path, locator in FIELD_LOCATORS.items()
        if path.startswith(prefixes_with_dot)
    )


def protocol_fields(protocol: str) -> StrValues:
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
