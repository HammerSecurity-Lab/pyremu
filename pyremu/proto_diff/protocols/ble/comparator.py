"""L2CAP 轨迹的语义比较."""

from __future__ import annotations

from pyremu.basic_types import ObjectPair, ObjectTriple
from pyremu.proto_diff.differential.compare import Mismatch
from pyremu.proto_diff.types import Comparator, TraceEvents

SignalingEntry = ObjectPair
SignalingSignature = tuple[SignalingEntry, ...]
DataEntry = ObjectTriple
DataSignature = tuple[DataEntry, ...]


class L2capComparator(Comparator):
    """比较信令序列与数据 PDU 的通道和长度序列."""

    protocol = "l2cap"

    def compare(
        self,
        direction: str,
        expected: TraceEvents,
        actual: TraceEvents,
    ) -> list[Mismatch]:
        mismatches: list[Mismatch] = []
        mismatches.extend(
            self._compare_value(
                "l2cap.signaling",
                direction,
                self._signaling_signature(expected),
                self._signaling_signature(actual),
            )
        )
        mismatches.extend(
            self._compare_value(
                "l2cap.data",
                direction,
                self._data_signature(expected),
                self._data_signature(actual),
            )
        )
        return mismatches

    @staticmethod
    def _compare_value(
        rule: str,
        direction: str,
        expected: object,
        actual: object,
    ) -> list[Mismatch]:
        if expected == actual:
            return []
        return [Mismatch(rule, direction, 0, expected, actual)]

    @staticmethod
    def _signaling_signature(
        events: TraceEvents,
    ) -> SignalingSignature:
        return tuple(
            (event.field("code"), event.field("ident"))
            for event in events
            if event.kind == "signaling"
        )

    @staticmethod
    def _data_signature(
        events: TraceEvents,
    ) -> DataSignature:
        return tuple(
            (
                event.field("cid"),
                event.length,
                event.field("payload_sha256"),
            )
            for event in events
            if event.kind == "data"
        )


__all__ = ["L2capComparator"]
