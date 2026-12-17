"""按给定随机流执行协议字段字节变异."""

from __future__ import annotations

import random


class ByteMutator:
    """持有随机流的字节变异操作集合."""

    def __init__(self, rng: random.Random) -> None:
        self._rng = rng

    def flip_bit(self, old: bytes) -> bytes:
        data = bytearray(old)
        size = len(data)
        if size:
            bit = self._rng.randrange(size * 8)
            data[size - 1 - bit // 8] ^= 1 << (bit % 8)
        return bytes(data)

    def flip_byte_run(self, old: bytes) -> bytes:
        """翻转一段连续字节; 单字节翻转该字节, 多字节至少翻转两个字节."""
        size = len(old)
        data = bytearray(old)
        if size <= 1:
            for index in range(size):
                data[index] ^= 0xFF
            return bytes(data)
        maximum = min(size, 16)
        length = self._rng.randint(2, maximum)
        start = self._rng.randrange(size - length + 1)
        for index in range(start, start + length):
            data[index] ^= 0xFF
        return bytes(data)

    def boundary(self, old: bytes) -> bytes:
        size = len(old)
        maximum = (1 << (size * 8)) - 1
        return self._rng.choice((0, 1, maximum - 1, maximum)).to_bytes(
            size, "big"
        )

    def length_mismatch(self, old: bytes) -> bytes:
        """改变给定字节串的实际长度."""
        size = len(old)
        if size == 0:
            return self._rng.randbytes(self._rng.randint(1, 16))
        if self._rng.randrange(2) == 0:
            cut = self._rng.randrange(1, size) if size > 1 else 0
            return old[:cut]
        upper = min(size, 16)
        return old + self._rng.randbytes(self._rng.randint(1, upper))

    def shift(self, old: bytes) -> bytes:
        """给整数值叠加一个小偏移, 保持原字段宽度."""
        size = len(old)
        value = int.from_bytes(old, "big")
        delta = self._rng.choice((-1, 1, -2, 2, -0x80, 0x80, -0x8000, 0x8000))
        modulus = 1 << (size * 8)
        new_value = (value + delta) % modulus
        if new_value == value:
            new_value = (value ^ 1) % modulus
        return new_value.to_bytes(size, "big")

    def invert(self, old: bytes) -> bytes:
        return bytes(byte ^ 0xFF for byte in old)

    def random(self, old: bytes) -> bytes:
        return self._rng.randbytes(len(old))


__all__ = ["ByteMutator"]
