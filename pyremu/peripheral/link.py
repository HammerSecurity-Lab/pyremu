# SPDX-LICENSE-IDENTIFIER: MIT
"""帧级链路后端: 在设备与链路之间搬运帧.

发送路径在调用线程内直接写入链路; 到达帧由后台线程读入队列, 执行循环在
指令边界调用 :meth:`LinkClientBackend.drain_rx` 投递到设备或交付函数.
后端只持有设备的弱引用, 避免与设备形成引用环.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable
import threading
from typing import Protocol
import weakref

from pyremu.sock.net_link import NetLink, NetLinkError
from pyremu.utils.wrapper import weak_callback


class FrameReceiver(Protocol):
    """接收链路帧的设备或适配器."""

    def deliver_frame(self, frame: bytes) -> None:
        """投递一个到达帧."""
        ...


class LinkClientBackend:
    """经由帧级链路与模拟网络环境通信的后端.

    ``deliver`` 给出时, 到达帧交给该函数, 不再调用设备的 ``deliver_frame``.
    后端只持有设备、唤醒函数与交付函数的弱引用, 避免与设备或模拟器形成引用环.
    """

    RX_QUEUE_LIMIT = 1024
    RECV_TIMEOUT_S = 0.1

    def __init__(
        self,
        link: NetLink,
        wake: Callable[[], None] | None = None,
        deliver: Callable[[bytes], None] | None = None,
        direct_sink: Callable[[bytes], bool] | None = None,
    ) -> None:
        self._link = link
        self._wake = weak_callback(wake)
        self._deliver = weak_callback(deliver)
        self._direct_sink = weak_callback(direct_sink)
        self._device_ref: weakref.ref[FrameReceiver] | None = None
        self._rx_lock = threading.Condition()
        self._rx_frames: deque[bytes] = deque()
        self._stop_event = threading.Event()
        self._rx_dropped = 0
        self._tx_errors = 0
        self._thread = threading.Thread(
            target=self._receive_loop,
            name="frame-link-rx",
            daemon=True,
        )
        self._thread.start()

    def bind(self, device: FrameReceiver) -> None:
        self._device_ref = weakref.ref(device)

    def transmit(self, tx_frame: bytes) -> bytes | None:
        try:
            self._link.send(tx_frame)
        except NetLinkError, OSError, ValueError:
            self._tx_errors += 1
        return None

    def drain_rx(self, max_frames: int = 0) -> int:
        """把到达帧投递到设备或交付函数; 返回本次投递的帧数."""
        device = self._device_ref() if self._device_ref is not None else None
        if self._deliver is None and device is None:
            return 0
        with self._rx_lock:
            if max_frames > 0:
                limit = min(max_frames, len(self._rx_frames))
            else:
                limit = len(self._rx_frames)
            frames = [self._rx_frames.popleft() for _ in range(limit)]
        for frame in frames:
            if self._deliver is not None:
                self._deliver(frame)
            else:
                device.deliver_frame(frame)
        return len(frames)

    def wait_pending(self, count: int, timeout: float) -> bool:
        """等待已到达但尚未投递的帧数达到 count."""
        with self._rx_lock:
            return self._rx_lock.wait_for(
                lambda: len(self._rx_frames) >= count,
                timeout,
            )

    @property
    def pending(self) -> int:
        """已到达但尚未投递的帧数."""
        with self._rx_lock:
            return len(self._rx_frames)

    @property
    def rx_dropped(self) -> int:
        return self._rx_dropped

    @property
    def tx_errors(self) -> int:
        return self._tx_errors

    def stop(self) -> None:
        """停止接收线程并关闭链路."""
        if self._stop_event.is_set():
            return
        self._stop_event.set()
        self._thread.join(timeout=1.0)
        self._link.close()

    def _receive_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                frame = self._link.receive(self.RECV_TIMEOUT_S)
            except NetLinkError, OSError:
                return
            if frame is None:
                continue
            if self._direct_sink is not None:
                if self._direct_sink(frame) and self._wake is not None:
                    self._wake()
                continue
            with self._rx_lock:
                if len(self._rx_frames) >= self.RX_QUEUE_LIMIT:
                    self._rx_dropped += 1
                    continue
                self._rx_frames.append(frame)
                self._rx_lock.notify_all()
            if self._wake is not None:
                self._wake()
