# SPDX-LICENSE-IDENTIFIER: MIT
"""UART 测试共用的构造辅助."""

from __future__ import annotations

from pyremu.peripheral.uart import UART

TXDATA = 0x00


def make_uart(sink: list[str]) -> UART:
    return UART(base=0x1000_0000, tx_callback=sink.append)
