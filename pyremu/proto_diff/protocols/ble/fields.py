"""HCI 与 L2CAP 字段定位: 由协议定义解析结果给出字段区间."""

from __future__ import annotations

from pyremu.proto_diff.fuzz.fields import (
    register_field,
    register_field_root,
    register_protocol_matcher,
)
from pyremu.proto_diff.protocols.ble.tunnel import (
    is_tunnel_frame,
    tunnel_payload,
)
from pyremu.proto_diff.protocols.schema.locator import SchemaFieldLocator
from pyremu.proto_diff.types import Span

_HCI_LOCATOR = SchemaFieldLocator("hci", "hci")
_TUNNEL_HCI_LOCATOR = SchemaFieldLocator("ble_tunnel", "hci")
_L2CAP_LOCATOR = SchemaFieldLocator("hci", "l2cap")
_TUNNEL_L2CAP_LOCATOR = SchemaFieldLocator("ble_tunnel", "l2cap")
_HCI_FIELDS = (
    ("packet_type", "packet_type"),
    ("handle", "handle_flags"),
    ("length", "data_length"),
    ("payload", "payload"),
)
_L2CAP_FIELDS = (
    ("length", "length"),
    ("cid", "cid"),
    ("payload", "payload"),
    ("signaling_code", "code"),
    ("signaling_ident", "ident"),
    ("signaling_length", "signal_length"),
)


def _hci_root(frame: bytes) -> str:
    return "ble_tunnel" if is_tunnel_frame(frame) else "hci"


def _hci_span(frame: bytes, field: str) -> Span | None:
    locator = _TUNNEL_HCI_LOCATOR if is_tunnel_frame(frame) else _HCI_LOCATOR
    span = locator.span(frame, field)
    if span is None or (field == "payload" and span[1] <= 0):
        return None
    return span


def _l2cap_span(frame: bytes, field: str) -> Span | None:
    locator = (
        _TUNNEL_L2CAP_LOCATOR if is_tunnel_frame(frame) else _L2CAP_LOCATOR
    )
    span = locator.span(frame, field)
    if span is None or (field == "payload" and span[1] <= 0):
        return None
    return span


def _hci_packet_type(frame: bytes) -> int | None:
    payload = tunnel_payload(frame) or frame
    return payload[0] if payload else None


def register_fields() -> None:
    """登记 HCI 与 L2CAP 字段."""
    register_protocol_matcher(
        "hci",
        lambda frame: _hci_packet_type(frame) in (1, 2, 4),
    )
    register_protocol_matcher(
        "l2cap",
        lambda frame: _hci_packet_type(frame) == 2,
    )
    for prefix in ("hci", "l2cap"):
        register_field_root(prefix, _hci_root)
    for prefix, fields, locate in (
        ("hci", _HCI_FIELDS, _hci_span),
        ("l2cap", _L2CAP_FIELDS, _l2cap_span),
    ):
        for label, field in fields:
            register_field(
                f"{prefix}.{label}",
                lambda frame, name=field, fn=locate: fn(frame, name),
            )
