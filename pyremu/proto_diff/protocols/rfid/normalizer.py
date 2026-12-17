"""RFID 事件的归一化与比较."""

from __future__ import annotations

from pyremu.proto_diff.protocols.common import (
    RecordFieldComparator,
    RecordFieldNormalizer,
)
from pyremu.proto_diff.protocols.rfid.parser import FIELDS, PROTOCOL


class RfidNormalizer(RecordFieldNormalizer):
    """记录 RFID 帧的标志、命令与数据长度."""

    def __init__(self) -> None:
        super().__init__(PROTOCOL, "command", PROTOCOL, FIELDS)


class RfidComparator(RecordFieldComparator):
    """按 RFID 字段逐事件比较."""

    def __init__(self) -> None:
        super().__init__(PROTOCOL)
