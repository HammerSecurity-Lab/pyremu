# SPDX-LICENSE-IDENTIFIER: MIT
"""HCI H4 串口设备: 串口字节流与 HCI 控制器之间的分帧.

H4 在每条报文前加一个类型字节:

    0x01 命令    [类型][操作码 2][参数长度 1][参数]
    0x02 ACL 数据 [类型][连接句柄 2][数据长度 2][数据]
    0x03 SCO 数据 [类型][连接句柄 2][数据长度 1][数据]
    0x04 事件    [类型][事件码 1][参数长度 1][参数]

本模块只负责分帧与字节流方向的管理, 命令与事件的语义由注入的控制器实现.
"""

from __future__ import annotations

from collections import deque
from typing import Protocol

HCI_COMMAND = 0x01
HCI_ACL = 0x02
HCI_SCO = 0x03
HCI_EVENT = 0x04

# 类型字节之后固定头部的字节数.
_HEADER_BYTES = {
    HCI_COMMAND: 3,  # 操作码 2 + 参数长度 1
    HCI_ACL: 4,  # 连接句柄 2 + 数据长度 2
    HCI_SCO: 3,  # 连接句柄 2 + 数据长度 1
    HCI_EVENT: 2,  # 事件码 1 + 参数长度 1
}

# 头部最后一个字段为负载长度; ACL 的长度字段宽 2 字节, 其余宽 1 字节.
_LENGTH_WIDTH = {
    HCI_COMMAND: 1,
    HCI_ACL: 2,
    HCI_SCO: 1,
    HCI_EVENT: 1,
}
_MAX_PACKET_BYTES = 1 << 16


class HciController(Protocol):
    """H4 设备使用的 HCI 控制器接口."""

    def from_host(self, packet: bytes) -> None:
        """处理来自客机 HCI 栈的完整报文."""
        ...

    def from_link(self, packet: bytes) -> None:
        """处理来自链路对端的完整报文."""
        ...

    def poll_host(self) -> list[bytes]:
        """取出待交给客机 HCI 栈的报文."""
        ...

    def poll_link(self) -> list[bytes]:
        """取出待发往链路对端的报文."""
        ...


class H4Reassembler:
    """把串口字节流重组为完整的 H4 报文."""

    def __init__(self) -> None:
        self._buffer = bytearray()

    def feed(self, data: bytes) -> list[bytes]:
        """追加字节并返回本次可组成的完整报文列表.

        遇到未知类型字节时丢弃缓冲区, 等待下一字节重新同步.
        """
        self._buffer.extend(data)
        packets: list[bytes] = []
        while self._buffer:
            packet_type = self._buffer[0]
            header_bytes = _HEADER_BYTES.get(packet_type)
            if header_bytes is None:
                self._buffer.clear()
                break
            if len(self._buffer) < 1 + header_bytes:
                break
            length_width = _LENGTH_WIDTH[packet_type]
            length_offset = header_bytes - length_width
            payload_len = int.from_bytes(
                self._buffer[1 + length_offset : 1 + header_bytes],
                "little",
            )
            total = 1 + header_bytes + payload_len
            if total > _MAX_PACKET_BYTES:
                self._buffer.clear()
                break
            if len(self._buffer) < total:
                break
            packets.append(bytes(self._buffer[:total]))
            del self._buffer[:total]
        return packets

    def clear(self) -> None:
        """丢弃未组成的字节."""
        self._buffer.clear()

    @property
    def pending(self) -> int:
        """尚未组成完整报文的字节数."""
        return len(self._buffer)


class HciDevice:
    """经 H4 串口与客机 HCI 栈交互的控制器设备.

    客机侧为内核 HCI 栈, 经串口写入的命令与 ACL 数据交给 ``controller``;
    发给客机的事件与 ACL 数据由 :meth:`drain_guest` 取出. 发往链路的 ACL
    数据由 :meth:`drain_link` 取出, 对端到达的数据经 :meth:`feed_link` 注入.
    """

    def __init__(
        self,
        controller: HciController,
    ) -> None:
        self._controller = controller
        self._reassembler = H4Reassembler()
        self._guest_rx: deque[bytes] = deque()

    def feed_guest(self, data: bytes) -> None:
        """处理客机经串口写入的 H4 字节."""
        for packet in self._reassembler.feed(data):
            self._controller.from_host(packet)
        self._collect_guest_tx()

    def feed_link(self, packet: bytes) -> None:
        """处理链路对端到达的报文."""
        self._controller.from_link(packet)
        self._collect_guest_tx()

    def drain_guest(self) -> bytes:
        """取出待写入客机串口的 H4 字节."""
        chunks = list(self._guest_rx)
        self._guest_rx.clear()
        return b"".join(chunks)

    def drain_link(self) -> list[bytes]:
        """取出待发往链路对端的报文."""
        return self._controller.poll_link()

    def _collect_guest_tx(self) -> None:
        for packet in self._controller.poll_host():
            self._guest_rx.append(packet)
