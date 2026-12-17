"""网络校验和计算用例."""

from __future__ import annotations

from pyremu.utils.checksum import checksum16


def test_checksum16_matches_rfc1071_example() -> None:
    data = b"\x00\x01\xf2\x03\xf4\xf5\xf6\xf7"
    assert checksum16(data) == 0x220D


def test_checksum16_supports_any_byte_length() -> None:
    assert checksum16(b"") == 0xFFFF
    assert checksum16(b"\x01") == checksum16(b"\x01\x00")
    assert checksum16(b"\x01\x02\x03") == checksum16(b"\x01\x02\x03\x00")
    for length in range(1, 12):
        data = bytes(range(length))
        padded = data + (b"\x00" if length % 2 else b"")
        assert checksum16(data) == checksum16(padded)


def test_checksum16_accepts_bytearray_and_memoryview() -> None:
    data = b"\x12\x34\xab\xcd"
    assert checksum16(bytearray(data)) == checksum16(data)
    assert checksum16(memoryview(data)) == checksum16(data)
