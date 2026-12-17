# SPDX-LICENSE-IDENTIFIER: MIT
"""HCI H4 串口设备的分帧与控制器交互测试."""

from __future__ import annotations

import pytest

from pyremu.peripheral.uart.hci import (
    H4Reassembler,
    HciDevice,
)
from pyremu.proto_diff.protocols.ble.controller import (
    acl_packet,
    command,
    command_complete,
    MinimalController,
    OP_READ_BD_ADDR,
    OP_READ_BUFFER_SIZE,
    OP_RESET,
)

ADDRESS = bytes.fromhex("010203040506")


def _device() -> tuple[HciDevice, MinimalController]:
    controller = MinimalController(address=ADDRESS)
    return HciDevice(controller), controller


class TestH4Reassembler:
    """字节流到完整报文的边界处理."""

    def test_waits_for_complete_packet(self):
        """头部已到而负载未到时保留缓冲区."""
        packet = command(OP_READ_BUFFER_SIZE)
        reassembler = H4Reassembler()
        assert reassembler.feed(packet[:-1]) == []
        assert reassembler.pending == len(packet) - 1
        assert reassembler.feed(packet[-1:]) == [packet]
        assert reassembler.pending == 0

    def test_splits_two_packets_in_one_chunk(self):
        """同一段字节中的两条报文分别取出."""
        first = command(OP_READ_BUFFER_SIZE)
        second = acl_packet(0x0040, b"abc")
        assert H4Reassembler().feed(first + second) == [first, second]

    def test_unknown_type_discards_buffer(self):
        """未知类型字节丢弃缓冲区, 下一字节重新同步."""
        reassembler = H4Reassembler()
        reassembler.feed(b"\x09\x01\x02")
        packet = command(OP_RESET)
        assert reassembler.feed(packet) == [packet]

    def test_oversized_length_discards_buffer(self):
        """负载长度超过上限时丢弃缓冲区."""
        reassembler = H4Reassembler()
        header = bytes([0x02]) + b"\x00\x00" + b"\xff\xff"
        assert reassembler.feed(header) == []
        assert reassembler.pending == 0


class TestHciDevice:
    """命令、事件与 ACL 数据在客机与链路之间的流向."""

    def test_command_complete(self):
        """客机命令得到 Command Complete 事件."""
        device, _controller = _device()
        device.feed_guest(command(OP_READ_BD_ADDR))
        expected = command_complete(OP_READ_BD_ADDR, b"\x00" + ADDRESS)
        assert device.drain_guest() == expected

    def test_command_split_across_writes(self):
        """命令分两次写入仍组成一条报文."""
        device, _controller = _device()
        packet = command(OP_READ_BUFFER_SIZE)
        device.feed_guest(packet[:2])
        assert device.drain_guest() == b""
        device.feed_guest(packet[2:])
        assert device.drain_guest().startswith(b"\x04\x0e")

    def test_guest_acl_goes_to_link(self):
        """客机 ACL 数据进入链路方向的队列."""
        device, _controller = _device()
        packet = acl_packet(0x0040, b"payload")
        device.feed_guest(packet)
        assert device.drain_link() == [packet]

    def test_link_acl_goes_to_guest(self):
        """对端 ACL 数据改写为本地句柄后交给客机."""
        device, controller = _device()
        packet = acl_packet(0x0081, b"payload")
        device.feed_link(packet)
        expected = acl_packet(controller.handle, b"payload")
        assert device.drain_guest() == expected

    def test_unconnected_non_acl_is_ignored(self):
        """对端事件不会交给客机."""
        device, _controller = _device()
        device.feed_link(b"\x04\x0e\x01\x00")
        assert device.drain_guest() == b""

    @pytest.mark.parametrize(
        "opcode",
        [OP_RESET, OP_READ_BD_ADDR, OP_READ_BUFFER_SIZE],
    )
    def test_known_commands_answered(self, opcode: int):
        """已登记的命令均返回 Command Complete."""
        device, _controller = _device()
        device.feed_guest(command(opcode))
        response = device.drain_guest()
        assert response[:2] == b"\x04\x0e"
        assert response[4:6] == opcode.to_bytes(2, "little")
