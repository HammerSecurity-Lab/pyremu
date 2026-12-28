# SPDX-LICENSE-IDENTIFIER: MIT
"""共享内存消息队列的进程间收发."""

from __future__ import annotations

from dataclasses import dataclass
import multiprocessing

import pytest

from pyremu.basic_types import BYTES_CODEC, SharedQueue


@dataclass(frozen=True)
class Item:
    number: int
    label: str


def _context():
    return multiprocessing.get_context("spawn")


def _put_item_worker(target: SharedQueue[Item]) -> None:
    target.put(Item(7, "seven"))


def _producer_worker(target: SharedQueue[bytes], start) -> None:
    start.wait(2.0)
    target.put(b"late")


def _consumer_worker(target: SharedQueue[bytes], is_started, output) -> None:
    is_started.set()
    output.put(target.get(5.0))


def test_generic_object_round_trip_across_processes() -> None:
    queue = SharedQueue[Item].create(1 << 16)
    ctx = _context()

    process = ctx.Process(target=_put_item_worker, args=(queue,))
    process.start()
    try:
        assert queue.get(2.0) == Item(7, "seven")
    finally:
        process.join(2.0)
        queue.dispose()


def test_bytes_identity_round_trip() -> None:
    queue = SharedQueue[bytes].create(4096, codec=BYTES_CODEC)
    try:
        queue.put(b"frame")
        assert queue.get(1.0) == b"frame"
    finally:
        queue.dispose()


def test_get_blocks_until_producer_puts() -> None:
    queue = SharedQueue[bytes].create(4096)
    ctx = _context()
    gate = ctx.Event()

    process = ctx.Process(target=_producer_worker, args=(queue, gate))
    process.start()
    gate.set()
    try:
        assert queue.get(2.0) == b"late"
    finally:
        process.join(2.0)
        queue.dispose()


def test_put_recovers_after_consumer_frees_space() -> None:
    queue = SharedQueue[bytes].create(256)
    try:
        queue.put(b"x" * 128, timeout=0.1)
        with pytest.raises(TimeoutError):
            queue.put(b"y" * 128, timeout=0.01)
        assert queue.get(0.1) == b"x" * 128
        queue.put(b"y" * 128, timeout=0.1)
        assert queue.get(0.1) == b"y" * 128
    finally:
        queue.dispose()


def test_pending_bytes_tracks_unread_data() -> None:
    queue = SharedQueue[bytes].create(4096)
    try:
        assert queue.pending_bytes == 0
        queue.put(b"abc")
        assert queue.pending_bytes > 0
        assert queue.get(1.0) == b"abc"
        assert queue.pending_bytes == 0
    finally:
        queue.dispose()


def test_empty_queue_times_out() -> None:
    queue = SharedQueue[bytes].create(4096)
    try:
        assert queue.get(0.01) is None
    finally:
        queue.dispose()


def test_full_queue_put_times_out() -> None:
    queue = SharedQueue[bytes].create(256)
    try:
        with pytest.raises(TimeoutError):
            for _ in range(100):
                queue.put(b"x" * 64, timeout=0.01)
    finally:
        queue.dispose()


def test_close_wakes_blocked_consumer() -> None:
    queue = SharedQueue[bytes].create(4096)
    ctx = _context()
    started = ctx.Event()
    result = ctx.Queue()

    process = ctx.Process(
        target=_consumer_worker,
        args=(queue, started, result),
    )
    process.start()
    try:
        assert started.wait(2.0)
        queue.close()
        assert result.get(2.0) is None
    finally:
        process.join(2.0)
        queue.dispose()


def test_put_after_close_raises() -> None:
    queue = SharedQueue[bytes].create(4096)
    try:
        queue.close()
        with pytest.raises(RuntimeError):
            queue.put(b"late")
    finally:
        queue.dispose()


def test_reset_reopens_closed_queue() -> None:
    """已关闭队列重置后可再次收发, 且不保留重置前的数据."""
    queue = SharedQueue[bytes].create(4096)
    try:
        queue.put(b"old")
        queue.close()
        assert queue.is_closed
        queue.reset()
        assert not queue.is_closed
        assert queue.get(0.01) is None
        queue.put(b"new")
        assert queue.get(1.0) == b"new"
    finally:
        queue.dispose()
