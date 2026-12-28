"""字节序列的定宽整数读取: 大端与小端两种解释."""

from __future__ import annotations

from functools import partial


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


read_be08 = partial(read_be, size=1)
read_be16 = partial(read_be, size=2)
read_be32 = partial(read_be, size=4)
read_be64 = partial(read_be, size=8)

read_le08 = partial(read_le, size=1)
read_le16 = partial(read_le, size=2)
read_le32 = partial(read_le, size=4)
read_le64 = partial(read_le, size=8)


def replace_byte(data: bytes, idx: int, val: int) -> bytes:
    """把指定偏移处的一个字节替换为新值."""
    return data[:idx] + bytes((val & 0xFF,)) + data[idx + 1 :]
