"""ARP 字段定位: 由协议定义解析结果给出字段区间."""

from __future__ import annotations

from pyremu.proto_diff.fuzz.fields import register_field, register_field_root
from pyremu.proto_diff.protocols.schema.locator import SchemaFieldLocator

_LOCATOR = SchemaFieldLocator("ethernet", "arp")


def register_fields() -> None:
    """登记 ARP 字段."""
    register_field_root("arp", "ethernet")
    for name in (
        "oper",
        "sender_mac",
        "sender_ip",
        "target_mac",
        "target_ip",
    ):
        register_field(
            f"arp.{name}",
            lambda frame, field=name: _LOCATOR.span(frame, field),
        )
