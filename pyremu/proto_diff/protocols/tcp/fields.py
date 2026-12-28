"""TCP 字段定位: 由协议定义解析结果给出字段区间."""

from __future__ import annotations

from pyremu.basic_types import IntPair
from pyremu.proto_diff.fuzz.fields import register_field, register_field_root
from pyremu.proto_diff.protocols.schema.locator import SchemaFieldLocator

_LOCATOR = SchemaFieldLocator("ethernet", "tcp")
_FIELDS = (
    ("src_port", "src_port"),
    ("dst_port", "dst_port"),
    ("seq", "seq"),
    ("ack", "ack"),
    ("data_offset", "offset_reserved"),
    ("flags", "flags"),
    ("window", "window"),
    ("checksum", "checksum"),
    ("urgent", "urgent_pointer"),
    ("options", "options"),
    ("payload", "payload"),
)


def _span(
    frame: bytes,
    field: str,
) -> IntPair | None:
    span = _LOCATOR.span(frame, field)
    if span is None or (field in ("options", "payload") and span[1] <= 0):
        return None
    return span


def register_fields() -> None:
    """登记 TCP 字段与传输层首部终点."""
    register_field_root("tcp", "ethernet")
    for label, field in _FIELDS:
        register_field(
            f"tcp.{label}",
            lambda frame, name=field: _span(frame, name),
        )
