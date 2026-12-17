"""待确认报文与重传队列."""

from __future__ import annotations

from collections.abc import Hashable
from dataclasses import dataclass


@dataclass(frozen=True)
class RetransmitItem:
    """一条到达重传时刻的报文."""

    key: Hashable
    offset: int
    data: bytes
    attempt: int


@dataclass
class _RetransmitEntry:
    offset: int
    data: bytes
    deadline_ms: int
    attempts: int = 0


class RetransmitQueue:
    """按逻辑时间管理待确认报文与重传次数."""

    def __init__(
        self,
        timeout_ms: int,
        max_retries: int = 3,
        backoff: float = 1.0,
    ) -> None:
        if timeout_ms <= 0:
            raise ValueError("超时时间必须为正数")
        if max_retries < 0:
            raise ValueError("重传次数不能为负")
        if backoff < 1.0:
            raise ValueError("退避系数不能小于 1")
        self._timeout_ms = timeout_ms
        self._max_retries = max_retries
        self._backoff = backoff
        self._entries: dict[Hashable, _RetransmitEntry] = {}

    def add(
        self,
        key: Hashable,
        offset: int,
        data: bytes,
        now_ms: int,
    ) -> None:
        self._entries[key] = _RetransmitEntry(
            offset=offset,
            data=data,
            deadline_ms=now_ms + self._timeout_ms,
        )

    def ack(self, key: Hashable) -> bool:
        return self._entries.pop(key, None) is not None

    def ack_prefix(self, offset: int) -> list[Hashable]:
        """确认所有结束偏移不大于给定值的报文."""
        acked = [
            key
            for key, entry in self._entries.items()
            if entry.offset + len(entry.data) <= offset
        ]
        for key in acked:
            del self._entries[key]
        return acked

    def due(self, now_ms: int) -> list[RetransmitItem]:
        items: list[RetransmitItem] = []
        expired: list[Hashable] = []
        for key, entry in self._entries.items():
            if entry.deadline_ms > now_ms:
                continue
            if entry.attempts >= self._max_retries:
                expired.append(key)
                continue
            entry.attempts += 1
            delay = round(self._timeout_ms * (self._backoff**entry.attempts))
            entry.deadline_ms = now_ms + delay
            items.append(
                RetransmitItem(key, entry.offset, entry.data, entry.attempts)
            )
        for key in expired:
            del self._entries[key]
        return items

    def next_deadline_ms(self) -> int | None:
        if not self._entries:
            return None
        return min(entry.deadline_ms for entry in self._entries.values())

    @property
    def is_empty(self) -> bool:
        return not self._entries
