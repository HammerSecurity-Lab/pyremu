"""IEEE 802.15.4 MAC 字段定位: 由协议定义解析结果给出字段区间."""

from __future__ import annotations

from pyremu.proto_diff.fuzz.fields import (
    register_field,
    register_field_root,
    register_protocol_matcher,
)
from pyremu.proto_diff.protocols.schema.locator import SchemaFieldLocator
from pyremu.proto_diff.protocols.schema.runtime import parse_protocol_chain
from pyremu.proto_diff.types import Span

_LOCATOR = SchemaFieldLocator("ieee802154", "ieee802154")
_FIELDS = (
    ("fcf", "frame_control"),
    ("seq", "seq"),
    ("payload", "payload"),
)


def _span(frame: bytes, field: str) -> Span | None:
    span = _LOCATOR.span(frame, field)
    if span is None or (field == "payload" and span[1] <= 0):
        return None
    return span


def register_fields() -> None:
    """登记 IEEE 802.15.4 字段."""
    register_protocol_matcher(
        "ieee802154",
        lambda frame: (
            parse_protocol_chain("ethernet", frame).get("status") == "unknown"
        ),
    )
    register_field_root("ieee802154", "ieee802154")
    for label, field in _FIELDS:
        register_field(
            f"ieee802154.{label}",
            lambda frame, name=field: _span(frame, name),
        )
