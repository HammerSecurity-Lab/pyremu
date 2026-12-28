"""ICMP 与 ICMPv6 字段定位: 由协议定义解析结果给出字段区间."""

from __future__ import annotations

from pyremu.proto_diff.fuzz.fields import register_field, register_field_root
from pyremu.proto_diff.protocols.schema.locator import SchemaFieldLocator
from pyremu.proto_diff.types import Span

_ICMP_LOCATOR = SchemaFieldLocator("ethernet", "icmpv4")
_ICMPV6_LOCATOR = SchemaFieldLocator("ethernet", "icmpv6")
_ICMP_FIELDS = (
    ("type", "type"),
    ("code", "code"),
    ("checksum", "checksum"),
    ("id", "ident"),
    ("seq", "seq"),
    ("payload", "payload"),
)
_ICMPV6_FIELDS = (
    ("type", "type"),
    ("code", "code"),
    ("checksum", "checksum"),
    ("id", "ident"),
    ("seq", "seq"),
    ("flags", "flags"),
    ("target", "target"),
    ("payload", "payload"),
    ("options", "options"),
)


def _locate(
    locator: SchemaFieldLocator,
    frame: bytes,
    field: str,
) -> Span | None:
    span = locator.span(frame, field)
    if span is None or (field in ("payload", "options") and span[1] <= 0):
        return None
    return span


def register_fields() -> None:
    """登记 ICMP 与 ICMPv6 字段."""
    for prefix in ("icmp", "icmpv6"):
        register_field_root(prefix, "ethernet")
    for prefix, locator, fields in (
        ("icmp", _ICMP_LOCATOR, _ICMP_FIELDS),
        ("icmpv6", _ICMPV6_LOCATOR, _ICMPV6_FIELDS),
    ):
        for label, field in fields:
            register_field(
                f"{prefix}.{label}",
                lambda frame, loc=locator, name=field: _locate(
                    loc,
                    frame,
                    name,
                ),
            )
