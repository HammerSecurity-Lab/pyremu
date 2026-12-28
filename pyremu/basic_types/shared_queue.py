# SPDX-LICENSE-IDENTIFIER: MIT
"""共享内存上的有界消息队列.

队列内部按字节存储, 元素通过 SharedQueueCodec 转换; 内置 pickle 与
原始字节两种编码, 也可传入自定义编码. 队列头保存
单调递增的写索引、读索引与关闭标志, 生产者与消费者通过进程间条件变量同步.

关闭由任意一方发起: 关闭后等待者被唤醒, 已入队的元素仍可读出, 读出完毕后
``get`` 返回 ``None``; 新的 ``put`` 抛出 ``RuntimeError``. ``detach`` 只释放
本进程的共享内存映射, 不影响其它进程.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from multiprocessing import Condition
from multiprocessing.shared_memory import SharedMemory
import pickle
import struct
import threading
from typing import Generic, TypeVar

T = TypeVar("T")

_HEADER = struct.Struct("!QQQB")
_HEADER_SIZE = _HEADER.size
_LENGTH = struct.Struct("!I")
_LENGTH_SIZE = _LENGTH.size
_IS_CLOSED = 1


@dataclass(frozen=True)
class SharedQueueCodec(Generic[T]):
    """队列元素的序列化与反序列化.

    队列经 spawn 传给子进程时, 这两个函数须可被 pickle.
    """

    serialize: Callable[[T], bytes]
    deserialize: Callable[[bytes], T]


def _identity_bytes(data: bytes) -> bytes:
    return data


PICKLE_CODEC: SharedQueueCodec[object] = SharedQueueCodec(
    pickle.dumps,
    pickle.loads,
)
BYTES_CODEC: SharedQueueCodec[bytes] = SharedQueueCodec(
    _identity_bytes,
    _identity_bytes,
)


class SharedQueue(Generic[T]):
    """进程间共享内存上的有界消息队列."""

    def __init__(
        self,
        shm: SharedMemory,
        cond: Condition,
        codec: SharedQueueCodec[T],
    ) -> None:
        head, tail, total, _closed = _HEADER.unpack_from(shm.buf, 0)
        if head < tail or total < _HEADER_SIZE + _LENGTH_SIZE:
            raise ValueError("检测到共享队列越界")
        self._shm = shm
        self._buf = shm.buf
        self._cond = cond
        self._total = total
        self._capacity = total - _HEADER_SIZE
        self._codec = codec
        self._is_detached = False

    @classmethod
    def create(
        cls,
        capacity: int,
        codec: SharedQueueCodec[T] = PICKLE_CODEC,
        cond: Condition | None = None,
    ) -> SharedQueue[T]:
        shm = SharedMemory(create=True, size=capacity)
        _HEADER.pack_into(shm.buf, 0, 0, 0, capacity, 0)
        return cls(shm, cond or Condition(), codec)

    @classmethod
    def attach(
        cls,
        name: str,
        cond: Condition,
        codec: SharedQueueCodec[T] = PICKLE_CODEC,
    ) -> SharedQueue[T]:
        return cls(SharedMemory(name=name), cond, codec)

    @property
    def name(self) -> str:
        return self._shm.name

    def __getstate__(
        self,
    ) -> tuple[str, Condition, SharedQueueCodec[T]]:
        """以共享内存名与条件变量描述队列, 供 spawn 启动的子进程重新映射."""
        if self._is_detached:
            raise RuntimeError("共享内存队列已释放")
        return self._shm.name, self._cond, self._codec

    def __setstate__(
        self,
        state: tuple[str, Condition, SharedQueueCodec[T]],
    ) -> None:
        name, cond, codec = state
        self.__init__(SharedMemory(name=name), cond, codec)

    @property
    def is_closed(self) -> bool:
        """队列是否已关闭; 释放本地映射后视为关闭."""
        if self._is_detached:
            return True
        return bool(self._state()[3] & _IS_CLOSED)

    @property
    def is_detached(self) -> bool:
        return self._is_detached

    @property
    def pending_bytes(self) -> int:
        """返回队列中尚未读出的字节数."""
        with self._cond:
            if self._is_detached:
                return 0
            return self._used()

    def put(
        self,
        item: T,
        timeout: float | None = None,
    ) -> None:
        encoded = self._codec.serialize(item)
        payload = _LENGTH.pack(len(encoded)) + encoded
        need = len(payload)
        if need > self._capacity:
            raise ValueError("队列元素超过队列容量")
        with self._cond:
            if self.is_closed:
                raise RuntimeError("共享内存队列已关闭")
            while self._used() + need > self._capacity:
                if self.is_closed:
                    raise RuntimeError("共享内存队列已关闭")
                if not self._cond.wait(timeout):
                    raise TimeoutError("共享内存队列已满")
            if self.is_closed:
                raise RuntimeError("共享内存队列已关闭")
            head = self._head()
            self._write(head, payload)
            self._set_head(head + need)
            self._cond.notify_all()

    def get(self, timeout: float | None = None) -> T | None:
        with self._cond:
            if self._is_detached:
                return None
            while self._head() == self._tail():
                if self.is_closed:
                    return None
                if not self._cond.wait(timeout):
                    return None
            tail = self._tail()
            length = _LENGTH.unpack(self._read(tail, _LENGTH_SIZE))[0]
            body = self._read(tail + _LENGTH_SIZE, length)
            self._set_tail(tail + _LENGTH_SIZE + length)
            self._cond.notify_all()
            return self._codec.deserialize(body)

    def reset(self) -> None:
        """清空队列内容并重新打开, 供常驻进程复用同一共享内存队列."""
        if self._is_detached:
            raise RuntimeError("共享内存队列已释放")
        with self._cond:
            _head, _tail, total, _closed = self._state()
            _HEADER.pack_into(self._buf, 0, 0, 0, total, 0)
            self._cond.notify_all()

    def close(self, timeout: float | None = None) -> None:
        """标记队列关闭; 唤醒等待者的通知在后台线程执行.

        ``timeout`` 为获取条件变量的等待上限, 取 ``None`` 时一直等待.
        等待者可能在收到通知前自行超时并检查关闭标志. 通知单独放在后台线程,
        避免某个已终止进程残留的等待计数使 ``notify_all`` 永久阻塞收尾.
        """
        if (
            self._is_detached
            or self.is_closed
            or not self._cond.acquire(timeout=timeout)
        ):
            return
        try:
            if self.is_closed:
                return
            head, tail, total, _closed = self._state()
            _HEADER.pack_into(
                self._buf,
                0,
                head,
                tail,
                total,
                _IS_CLOSED,
            )
        finally:
            self._cond.release()
        threading.Thread(
            target=self._notify_closed,
            name="shared-queue-close",
            daemon=True,
        ).start()

    def _notify_closed(self) -> None:
        with self._cond:
            self._cond.notify_all()

    def detach(self) -> None:
        """释放本进程的共享内存映射."""
        if self._is_detached:
            return
        self._is_detached = True
        self._shm.close()

    def unlink(self) -> None:
        """释放共享内存名称, 已映射的进程仍可访问."""
        self._shm.unlink()

    def dispose(self) -> None:
        """关闭队列, 释放映射与共享内存名称."""
        self.close()
        self.detach()
        self.unlink()

    def _head(self) -> int:
        return self._state()[0]

    def _tail(self) -> int:
        return self._state()[1]

    def _used(self) -> int:
        head, tail, _total, _closed = self._state()
        return head - tail

    def _state(self) -> tuple[int, int, int, int]:
        return _HEADER.unpack_from(self._buf, 0)

    def _set_head(self, value: int) -> None:
        _head, tail, total, closed = self._state()
        _HEADER.pack_into(self._buf, 0, value, tail, total, closed)

    def _set_tail(self, value: int) -> None:
        head, _tail, total, closed = self._state()
        _HEADER.pack_into(self._buf, 0, head, value, total, closed)

    def _write(self, index: int, data: bytes) -> None:
        start = index % self._capacity
        first = min(len(data), self._capacity - start)
        self._buf[_HEADER_SIZE + start : _HEADER_SIZE + start + first] = data[
            :first
        ]
        rest = data[first:]
        if rest:
            self._buf[_HEADER_SIZE : _HEADER_SIZE + len(rest)] = rest

    def _read(self, index: int, length: int) -> bytes:
        start = index % self._capacity
        first = min(length, self._capacity - start)
        return bytes(
            self._buf[_HEADER_SIZE + start : _HEADER_SIZE + start + first]
        ) + bytes(self._buf[_HEADER_SIZE : _HEADER_SIZE + (length - first)])
