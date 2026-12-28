"""``proto_diff`` 的基础数据类型与基类."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass
import threading
import time
from typing import Any, TYPE_CHECKING

from pyremu.basic_types import FieldPair, FieldPairs, IntPair, StrIntPair
from pyremu.sock.errors import NetLinkError
from pyremu.utils.cast import cast_int, cast_str
from pyremu.utils.txt_fmt import to_plain

if TYPE_CHECKING:
    from pyremu.proto_diff.event_log import FrameRecord, FrameRecords
    from pyremu.proto_diff.semantics import SemanticFeedbacks
    from pyremu.sock.net_link import NetLink
    from pyremu.utils.compare import Mismatch


@dataclass(frozen=True, slots=True)
class EventLabel:
    """自动机迁移边的事件标签."""

    direction: str
    protocol: str
    kind: str
    fields: FieldPairs = ()
    offset: int | None = None
    length: int | None = None

    def to_json(self) -> dict:
        return to_plain(self)

    @classmethod
    def from_json(cls, item: object) -> EventLabel:
        if not isinstance(item, dict):
            raise ValueError("自动机迁移标签必须是对象")
        raw_fields = item.get("fields", ())
        if isinstance(raw_fields, dict):
            pairs: object = sorted(raw_fields.items())
        else:
            pairs = raw_fields
        if not isinstance(pairs, (list, tuple)):
            raise ValueError("自动机标签字段必须是数组或对象")
        fields: list[FieldPair] = []
        for pair in pairs:
            if not isinstance(pair, (list, tuple)) or len(pair) != 2:
                raise ValueError("自动机标签字段必须是键值对")
            fields.append((cast_str(pair[0]), pair[1]))
        offset = item.get("offset")
        length = item.get("length")
        return cls(
            direction=cast_str(item.get("direction", "")),
            protocol=cast_str(item.get("protocol", "")),
            kind=cast_str(item.get("kind", "")),
            fields=tuple(fields),
            offset=(cast_int(offset) if offset is not None else None),
            length=(cast_int(length) if length is not None else None),
        )


Span = IntPair
Locator = Callable[[bytes], Span | None]
TransportParseResult = tuple[dict | None, str]
FrameKey = StrIntPair


class FrameParser(ABC):
    """把整帧转换为事件日志元数据."""

    name: str

    @abstractmethod
    def parse(
        self,
        frame: bytes,
        is_include_payload: bool = False,
    ) -> dict:
        """返回 ``length``、``status`` 与已解析各层的字段."""


class TransportParser(ABC):
    """某种传输协议的头部解析器."""

    protocol: int
    name: str

    @abstractmethod
    def parse(
        self,
        frame: bytes,
        start: int,
    ) -> TransportParseResult:
        """解析位于 ``start`` 的传输层头.

        返回 ``(transport, status)``; 头不完整时 ``transport`` 为 ``None``,
        ``status`` 为 ``truncated``.
        """


@dataclass(frozen=True, slots=True)
class TraceEvent:
    """归一化后的一个协议事件.

    fields 为按名称排序的字段对; offset 与 length 描述数据区间,
    没有数据区间时均为 None. record_seq 用于合并多个归一化器的事件.
    """

    direction: str
    protocol: str
    kind: str
    fields: FieldPairs = ()
    offset: int | None = None
    length: int | None = None
    record_seq: int = 0

    def field(self, name: str) -> object | None:
        for key, value in self.fields:
            if key == name:
                return value
        return None

    def int_field(self, name: str) -> int | None:
        value = self.field(name)
        return value if isinstance(value, int) else None

    def to_label(self) -> EventLabel:
        """生成自动机迁移边使用的语义标签."""
        return EventLabel(
            direction=self.direction,
            protocol=self.protocol,
            kind=self.kind,
            fields=self.fields,
            offset=self.offset,
            length=self.length,
        )

    def to_json(self) -> dict:
        return {
            "direction": self.direction,
            "protocol": self.protocol,
            "kind": self.kind,
            "fields": {key: value for key, value in self.fields},
            "offset": self.offset,
            "length": self.length,
            "record_seq": self.record_seq,
        }


@dataclass(frozen=True, slots=True)
class ProtocolTrace:
    """一个变体的完整轨迹."""

    variant: str
    directions: dict[str, TraceEvents]

    def to_json(self) -> dict:
        return {
            "variant": self.variant,
            "directions": {
                direction: [event.to_json() for event in events]
                for direction, events in self.directions.items()
            },
        }


TraceEvents = tuple[TraceEvent, ...]


class TraceNormalizer(ABC):
    """把帧记录序列转换为某种协议的事件序列."""

    protocol: str

    @abstractmethod
    def normalize(
        self,
        records: FrameRecords,
    ) -> list[TraceEvent]:
        """返回该协议的全部事件; record_seq 用于恢复事件顺序."""


TraceNormalizers = tuple[TraceNormalizer, ...]


class Comparator(ABC):
    """某种协议在给定方向上的比较器."""

    protocol: str

    @abstractmethod
    def compare(
        self,
        direction: str,
        expected: TraceEvents,
        actual: TraceEvents,
    ) -> list[Mismatch]:
        """比较同一方向、同一协议的两组事件."""


class SemanticModel(ABC):
    """协议语义模型."""

    protocol: str

    @abstractmethod
    def observe(self, record: FrameRecord) -> SemanticFeedbacks:
        """观察一个帧记录, 返回其触发或满足的语义反馈."""

    def expire(self, now_ms: int) -> SemanticFeedbacks:
        """推进逻辑时钟, 返回超时的未应答请求反馈."""
        del now_ms
        return ()

    def next_deadline_ms(self) -> int | None:
        """返回最近一个待超时请求的截止时刻; 没有待超时请求时返回 None."""
        return None


class Endpoint(ABC):
    """链路上收发帧的端点基类."""

    config: Any

    def run(
        self,
        link: NetLink,
        stop_event: threading.Event | None = None,
    ) -> list[bytes]:
        received: list[bytes] = []
        with closing(link):
            self._send_initial(link)
            self._receive_frames(link, stop_event, received)
        return received

    def _receive_frames(
        self,
        link: NetLink,
        stop_event: threading.Event | None,
        received: list[bytes],
    ) -> None:
        deadline = time.monotonic() + self.config.timeout_s
        while stop_event is None or not stop_event.is_set():
            if time.monotonic() >= deadline:
                return
            try:
                frame = link.receive(0.1)
            except NetLinkError:
                return
            if frame is not None and self._accept_frame(link, frame, received):
                return

    def _accept_frame(
        self,
        link: NetLink,
        frame: bytes,
        received: list[bytes],
    ) -> bool:
        payload = self._decode(frame)
        if payload is None:
            return False
        received.append(payload)
        self._after_receive(link, frame, payload)
        return self.config.expect > 0 and len(received) >= self.config.expect

    @abstractmethod
    def _send_initial(self, link: NetLink) -> None:
        """发送端点启动时的初始帧."""

    @abstractmethod
    def _decode(self, frame: bytes) -> bytes | None:
        """从链路帧取出端点载荷; 不属于本端点的帧返回 None."""

    def _after_receive(
        self,
        link: NetLink,
        frame: bytes,
        payload: bytes,
    ) -> None:
        """收到载荷后的可选处理."""
        pass


__all__ = [
    "Comparator",
    "EventLabel",
    "Endpoint",
    "FrameParser",
    "Locator",
    "ProtocolTrace",
    "SemanticModel",
    "Span",
    "TraceEvent",
    "TraceEvents",
    "TraceNormalizer",
    "TransportParser",
]
