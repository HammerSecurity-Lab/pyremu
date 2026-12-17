"""IEEE 802.15.4 MAC 帧的归一化与比较."""

from __future__ import annotations

from pyremu.proto_diff.protocols.common import (
    RecordFieldComparator,
    RecordFieldNormalizer,
)
from pyremu.proto_diff.protocols.ieee802154.parser import FIELDS, PROTOCOL


class Ieee802154Normalizer(RecordFieldNormalizer):
    """记录 802.15.4 基础帧字段."""

    def __init__(self) -> None:
        super().__init__(PROTOCOL, "mac", PROTOCOL, FIELDS)


class Ieee802154Comparator(RecordFieldComparator):
    """比较 802.15.4 基础帧字段."""

    def __init__(self) -> None:
        super().__init__(PROTOCOL)
