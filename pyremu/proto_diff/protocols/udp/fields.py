# SPDX-LICENSE-IDENTIFIER: MIT
"""UDP 字段定位: 由协议定义解析结果给出字段区间."""

from __future__ import annotations

from pyremu.proto_diff.fuzz.fields import register_field, register_field_root
from pyremu.proto_diff.protocols.schema.locator import SchemaFieldLocator

_LOCATOR = SchemaFieldLocator("ethernet", "udp")


def register_fields() -> None:
    """登记 UDP 字段与传输层首部终点."""
    register_field_root("udp", "ethernet")
    for name in ("src_port", "dst_port", "length", "checksum", "payload"):
        register_field(
            f"udp.{name}",
            lambda frame, field=name: _LOCATOR.span(frame, field),
        )
