"""网络校验和计算."""

from __future__ import annotations

from collections.abc import Buffer


def checksum16(data: Buffer) -> int:
    """按 16 位反码和计算校验和.

    支持任意字节长度; 字节数为奇数时末尾按高字节补零参与计算.
    """
    view = memoryview(data).cast("B")
    total = 0
    index = 0
    size = len(view)
    while index + 1 < size:
        total += (view[index] << 8) | view[index + 1]
        index += 2
    if index < size:
        total += view[index] << 8
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


__all__ = ["checksum16"]
