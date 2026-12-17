"""LoRaWAN 事件的归一化与比较."""

from __future__ import annotations

from pyremu.proto_diff.protocols.common import (
    RecordFieldComparator,
    RecordFieldNormalizer,
)
from pyremu.proto_diff.protocols.lorawan.parser import FIELDS, PROTOCOL


class LorawanNormalizer(RecordFieldNormalizer):
    """记录 LoRaWAN 帧类型、地址、帧计数与端口."""

    def __init__(self) -> None:
        super().__init__(PROTOCOL, "mac", PROTOCOL, FIELDS)


class LorawanComparator(RecordFieldComparator):
    """按 LoRaWAN 字段逐事件比较."""

    def __init__(self) -> None:
        super().__init__(PROTOCOL)
