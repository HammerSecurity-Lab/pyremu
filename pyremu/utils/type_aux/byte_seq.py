"""字节序列的定宽整数读取: 大端与小端两种解释."""

from __future__ import annotations


def read_be(
    data: bytes,
    offset: int = 0,
    size: int | None = None,
    signed: bool = False,
) -> int:
    if size is None:
        size = len(data) - offset
    return int.from_bytes(
        data[offset : offset + size],
        "big",
        signed=signed,
    )


def read_le(
    data: bytes,
    offset: int = 0,
    size: int | None = None,
    signed: bool = False,
) -> int:
    if size is None:
        size = len(data) - offset
    return int.from_bytes(
        data[offset : offset + size],
        "little",
        signed=signed,
    )


def read_be08(data: bytes, offset: int = 0) -> int:
    return read_be(data, offset, 1)


def read_be16(data: bytes, offset: int = 0) -> int:
    return read_be(data, offset, 2)


def read_be32(data: bytes, offset: int = 0) -> int:
    return read_be(data, offset, 4)


def read_be64(data: bytes, offset: int = 0) -> int:
    return read_be(data, offset, 8)


def read_le08(data: bytes, offset: int = 0) -> int:
    return read_le(data, offset, 1)


def read_le16(data: bytes, offset: int = 0) -> int:
    return read_le(data, offset, 2)


def read_le32(data: bytes, offset: int = 0) -> int:
    return read_le(data, offset, 4)


def read_le64(data: bytes, offset: int = 0) -> int:
    return read_le(data, offset, 8)
