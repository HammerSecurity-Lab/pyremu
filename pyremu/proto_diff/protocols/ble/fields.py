"""HCI 与 L2CAP 字段定位."""

from __future__ import annotations

from pyremu.proto_diff.fuzz.fields import register_field, Span
from pyremu.proto_diff.protocols.ble.constants import (
    HCI_ACL_HEADER_LEN,
    HCI_ACL_PACKET,
    L2CAP_HEADER_LEN,
    L2CAP_SIGNALING_CID,
    L2CAP_SIGNALING_HEADER_LEN,
)

HCI_TUNNEL_ETHERTYPE = 0x88B5
ETH_HEADER_LEN = 14


def _hci_base(frame: bytes) -> int:
    if (
        len(frame) >= ETH_HEADER_LEN
        and int.from_bytes(frame[12:14], "big") == HCI_TUNNEL_ETHERTYPE
    ):
        return ETH_HEADER_LEN
    return 0


def _hci_span(
    frame: bytes,
    offset: int,
    size: int,
    *,
    is_acl: bool = False,
) -> Span | None:
    base = _hci_base(frame)
    start = base + offset
    if is_acl and (
        len(frame) < base + 1 + HCI_ACL_HEADER_LEN
        or frame[base] != HCI_ACL_PACKET
    ):
        return None
    if start + size > len(frame):
        return None
    return start, size


def _hci_payload(frame: bytes) -> Span | None:
    base = _hci_base(frame)
    if len(frame) < base + 1 + HCI_ACL_HEADER_LEN:
        return None
    if frame[base] != HCI_ACL_PACKET:
        return None
    length = int.from_bytes(frame[base + 3 : base + 5], "little")
    start = base + 1 + HCI_ACL_HEADER_LEN
    if length == 0 or start >= len(frame):
        return None
    end = min(len(frame), start + length)
    return start, end - start


def _l2cap_base(frame: bytes) -> int | None:
    base = _hci_base(frame)
    if len(frame) < base + 1 + HCI_ACL_HEADER_LEN + L2CAP_HEADER_LEN:
        return None
    if frame[base] != HCI_ACL_PACKET:
        return None
    return base + 1 + HCI_ACL_HEADER_LEN


def _l2cap_span(
    frame: bytes,
    offset: int,
    size: int,
) -> Span | None:
    base = _l2cap_base(frame)
    if base is None:
        return None
    start = base + offset
    if start + size > len(frame):
        return None
    return start, size


def _l2cap_payload(frame: bytes) -> Span | None:
    base = _l2cap_base(frame)
    if base is None:
        return None
    length = int.from_bytes(frame[base : base + 2], "little")
    start = base + L2CAP_HEADER_LEN
    if length == 0 or start >= len(frame):
        return None
    end = min(len(frame), start + length)
    return start, end - start


def _l2cap_signaling_span(
    frame: bytes,
    offset: int,
    size: int,
) -> Span | None:
    base = _l2cap_base(frame)
    if base is None:
        return None
    length = int.from_bytes(frame[base : base + 2], "little")
    cid = int.from_bytes(frame[base + 2 : base + 4], "little")
    if cid != L2CAP_SIGNALING_CID:
        return None
    if length < L2CAP_SIGNALING_HEADER_LEN:
        return None
    if base + L2CAP_HEADER_LEN + L2CAP_SIGNALING_HEADER_LEN > len(frame):
        return None
    start = base + L2CAP_HEADER_LEN + offset
    if start + size > len(frame):
        return None
    return start, size


def register_fields() -> None:
    """登记 HCI 与 L2CAP 字段."""
    register_field(
        "hci.packet_type",
        lambda f: _hci_span(f, 0, 1),
    )
    register_field(
        "hci.handle",
        lambda f: _hci_span(f, 1, 2, is_acl=True),
    )
    register_field(
        "hci.length",
        lambda f: _hci_span(f, 3, 2, is_acl=True),
    )
    register_field("hci.payload", _hci_payload)
    register_field(
        "l2cap.length",
        lambda f: _l2cap_span(f, 0, 2),
    )
    register_field(
        "l2cap.cid",
        lambda f: _l2cap_span(f, 2, 2),
    )
    register_field("l2cap.payload", _l2cap_payload)
    register_field(
        "l2cap.signaling_code",
        lambda f: _l2cap_signaling_span(f, 0, 1),
    )
    register_field(
        "l2cap.signaling_ident",
        lambda f: _l2cap_signaling_span(f, 1, 1),
    )
    register_field(
        "l2cap.signaling_length",
        lambda f: _l2cap_signaling_span(f, 2, 2),
    )
