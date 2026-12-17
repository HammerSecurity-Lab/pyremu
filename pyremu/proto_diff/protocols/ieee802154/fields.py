"""IEEE 802.15.4 MAC 字段定位."""

from __future__ import annotations

from pyremu.proto_diff.fuzz.fields import register_field, Span

_SHORT_ADDRESS = 2
_EXTENDED_ADDRESS = 3


def _header_length(frame: bytes) -> int | None:
    if len(frame) < 3:
        return None
    fcf = int.from_bytes(frame[0:2], "little")
    dest_mode = (fcf >> 10) & 0x3
    src_mode = (fcf >> 14) & 0x3
    pan_compression = (fcf >> 6) & 1
    if dest_mode not in (0, _SHORT_ADDRESS, _EXTENDED_ADDRESS):
        return None
    if src_mode not in (0, _SHORT_ADDRESS, _EXTENDED_ADDRESS):
        return None
    position = 3
    if dest_mode:
        position += 2
        position += 2 if dest_mode == _SHORT_ADDRESS else 8
    if src_mode:
        if pan_compression == 0:
            position += 2
        position += 2 if src_mode == _SHORT_ADDRESS else 8
    if position > len(frame):
        return None
    return position


def _field(
    frame: bytes,
    offset: int,
    size: int,
) -> Span | None:
    if offset + size > len(frame):
        return None
    return offset, size


def _payload(frame: bytes) -> Span | None:
    start = _header_length(frame)
    if start is None or start >= len(frame):
        return None
    return start, len(frame) - start


def register_fields() -> None:
    """登记 IEEE 802.15.4 字段."""
    register_field(
        "ieee802154.fcf",
        lambda f: _field(f, 0, 2),
    )
    register_field(
        "ieee802154.seq",
        lambda f: _field(f, 2, 1),
    )
    register_field("ieee802154.payload", _payload)
