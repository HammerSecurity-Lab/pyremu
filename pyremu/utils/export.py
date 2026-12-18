# SPDX-LICENSE-IDENTIFIER: MIT
"""通用内存结构导出: 把缓冲区原子写入指定文件路径."""

from __future__ import annotations

from os import PathLike
from pathlib import Path

from pyremu.utils.file_ops import write_bytes_atomic
from pyremu.utils.wrapper import raise_as


def as_byte_view(source: object) -> memoryview:
    """把字节序列或 ctypes 数组转换为字节视图."""
    with raise_as(
        TypeError,
        TypeError(f"无法导出该类型的内存结构: {type(source).__name__}"),
    ):
        return memoryview(source).cast("B")


def export_memory(source: object, path: PathLike) -> Path:
    """把内存结构导出到指定文件路径并返回该路径."""
    target = Path(path).expanduser().resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    write_bytes_atomic(target, as_byte_view(source))
    return target


__all__ = ["as_byte_view", "export_memory"]
