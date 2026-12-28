"""字节序列的 Myers 差分与统一格式输出.

实现采用 Myers 算法的线性空间变体: 每一步查找中间双向编辑路径,
不保存完整的 V 数组历史.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Generic, TypeVar

from pyremu.basic_types import IntQuad, NamedBytes
from pyremu.utils.compare import iter_diff_entries


class DiffOp(Enum):
    keep = 1
    insert = 2
    delete = 3


_T = TypeVar("_T")
IndexedValue = tuple[_T, int]
PositionedValue = tuple[int, _T]
DiffStep = tuple[DiffOp, IndexedValue]
LabeledLines = tuple[NamedBytes, ...]
StackItem = tuple[str, object]


@dataclass(frozen=True)
class DiffOpcode:
    """一段具有相同编辑标签的连续字节区间."""

    tag: DiffOp
    old_start: int
    old_end: int
    new_start: int
    new_end: int


@dataclass(frozen=True)
class DiffHunk:
    """统一格式中的一个差异块."""

    old_start: int
    old_length: int
    new_start: int
    new_length: int
    lines: LabeledLines

    def header(self) -> str:
        return (
            f"@@ -{self.old_start},{self.old_length} "
            f"+{self.new_start},{self.new_length} @@"
        )


def myers_diff_comparer(
    src: Sequence[_T],
    dst: Sequence[_T],
) -> list[DiffStep]:
    """按 DiffOp 输出逐元素的编辑操作与实际索引."""
    result: list[DiffStep] = []
    for op in myers_opcodes(src, dst):
        if op.tag is DiffOp.keep:
            result.extend(
                (DiffOp.keep, (src[index], index))
                for index in range(op.old_start, op.old_end)
            )
        elif op.tag is DiffOp.delete:
            result.extend(
                (DiffOp.delete, (src[index], index))
                for index in range(op.old_start, op.old_end)
            )
        else:
            result.extend(
                (DiffOp.insert, (dst[index], index))
                for index in range(op.new_start, op.new_end)
            )
    return result


@dataclass(frozen=True)
class DiffEntry(Generic[_T]):
    """一处按索引对齐的差异及其两侧取值."""

    index: int
    old: _T | None
    new: _T | None


def myers_entries(
    old: Sequence[_T],
    new: Sequence[_T],
) -> list[DiffEntry[_T]]:
    """返回所有差异位置及两侧取值; 缺失的一侧为 None."""
    entries: list[DiffEntry[_T]] = []
    opcodes = myers_opcodes(old, new)
    index = 0
    while index < len(opcodes):
        if opcodes[index].tag is DiffOp.keep:
            index += 1
            continue
        group = []
        while index < len(opcodes) and opcodes[index].tag is not DiffOp.keep:
            group.append(opcodes[index])
            index += 1
        deleted: list[PositionedValue] = []
        inserted: list[PositionedValue] = []
        for op in group:
            if op.tag is DiffOp.delete:
                deleted.extend(
                    (position, old[position])
                    for position in range(op.old_start, op.old_end)
                )
            else:
                inserted.extend(
                    (position, new[position])
                    for position in range(op.new_start, op.new_end)
                )
        for offset in range(max(len(deleted), len(inserted))):
            if offset < len(deleted) and offset < len(inserted):
                old_index, old_value = deleted[offset]
                _new_index, new_value = inserted[offset]
                entries.append(DiffEntry(old_index, old_value, new_value))
            elif offset < len(deleted):
                old_index, old_value = deleted[offset]
                entries.append(DiffEntry(old_index, old_value, None))
            else:
                new_index, new_value = inserted[offset]
                entries.append(DiffEntry(new_index, None, new_value))
    return entries


def content_entries(
    old: Sequence[_T],
    new: Sequence[_T],
) -> list[DiffEntry[_T]]:
    """按相同下标比较两侧取值, 返回所有不同位置."""
    if old == new:
        return []
    if isinstance(old, (bytes, bytearray, memoryview)) and isinstance(
        new, (bytes, bytearray, memoryview)
    ):
        return _byte_content_entries(old, new)
    entries: list[DiffEntry[_T]] = []
    for index in range(max(len(old), len(new))):
        old_value = old[index] if index < len(old) else None
        new_value = new[index] if index < len(new) else None
        if old_value != new_value:
            entries.append(DiffEntry(index, old_value, new_value))
    return entries


def compare_payloads(
    left: bytes,
    right: bytes,
) -> list[DiffEntry[int]]:
    """按索引比较两侧载荷内容."""
    return content_entries(left, right)


def _byte_content_entries(
    old: bytes | bytearray | memoryview,
    new: bytes | bytearray | memoryview,
) -> list[DiffEntry[int]]:
    """按分块定位字节差异并返回逐项取值."""
    return [
        DiffEntry(index, old_value, new_value)
        for index, old_value, new_value in iter_diff_entries(old, new)
    ]


def myers_opcodes(old: Sequence[_T], new: Sequence[_T]) -> list[DiffOpcode]:
    """计算 old 到 new 的 Myers 编辑脚本并合并连续编辑标签."""
    tags = _diff_tags(old, new)
    opcodes: list[DiffOpcode] = []
    old_pos = 0
    new_pos = 0
    index = 0
    while index < len(tags):
        tag = tags[index]
        old_start = old_pos
        new_start = new_pos
        while index < len(tags) and tags[index] is tag:
            if tag in (DiffOp.keep, DiffOp.delete):
                old_pos += 1
            if tag in (DiffOp.keep, DiffOp.insert):
                new_pos += 1
            index += 1
        opcodes.append(DiffOpcode(tag, old_start, old_pos, new_start, new_pos))
    return opcodes


def unified_diff(
    old: bytes,
    new: bytes,
    old_base: int = 0,
    new_base: int = 0,
    context_bytes: int = 3,
) -> list[DiffHunk]:
    """生成统一格式差异块.

    ``context_bytes`` 为每个差异块前后各保留的相同字节数, 取 0 时只输出
    变化区间.
    """
    if old == new:
        return []
    opcodes = myers_opcodes(old, new)
    changed = [
        index for index, op in enumerate(opcodes) if op.tag is not DiffOp.keep
    ]
    if not changed:
        return []
    ranges: list[IntQuad] = []
    for index in changed:
        op = opcodes[index]
        old_lo = max(0, op.old_start - context_bytes)
        old_hi = min(len(old), op.old_end + context_bytes)
        new_lo = max(0, op.new_start - (op.old_start - old_lo))
        new_hi = min(len(new), op.new_end + (old_hi - op.old_end))
        ranges.append((old_lo, old_hi, new_lo, new_hi))
    merged: list[IntQuad] = [ranges[0]]
    for old_lo, old_hi, new_lo, new_hi in ranges[1:]:
        last = merged[-1]
        if old_lo <= last[1] and new_lo <= last[3]:
            merged[-1] = (
                last[0],
                max(last[1], old_hi),
                last[2],
                max(last[3], new_hi),
            )
        else:
            merged.append((old_lo, old_hi, new_lo, new_hi))
    hunks: list[DiffHunk] = []
    for old_lo, old_hi, new_lo, new_hi in merged:
        lines = _hunk_lines(old[old_lo:old_hi], new[new_lo:new_hi])
        hunks.append(
            DiffHunk(
                old_base + old_lo,
                old_hi - old_lo,
                new_base + new_lo,
                new_hi - new_lo,
                lines,
            )
        )
    return hunks


def _diff_tags(old: Sequence[_T], new: Sequence[_T]) -> list[DiffOp]:
    result = []
    stack: list[StackItem] = [("pair", (old, new))]
    while stack:
        kind, payload = stack.pop()
        if kind == "count":
            count, tag = payload
            result.extend([tag] * count)
            continue
        a, b = payload
        if not a:
            result.extend([DiffOp.insert] * len(b))
            continue
        if not b:
            result.extend([DiffOp.delete] * len(a))
            continue
        prefix = _common_prefix(a, b)
        suffix = _common_suffix(a, b, prefix)
        if prefix or suffix:
            middle_a = a[prefix : len(a) - suffix]
            middle_b = b[prefix : len(b) - suffix]
            pieces: list[StackItem] = []
            if prefix:
                pieces.append(("count", (prefix, DiffOp.keep)))
            if middle_a or middle_b:
                pieces.append(("pair", (middle_a, middle_b)))
            if suffix:
                pieces.append(("count", (suffix, DiffOp.keep)))
            stack.extend(reversed(pieces))
            continue
        old_start, new_start, old_end, new_end = _middle_snake(a, b)
        if old_start == 0 and new_start == 0 and old_end == 0 and new_end == 0:
            _append_simple_replacement(result, a, b)
            continue
        snake_length = old_end - old_start
        right_a = a[old_end:]
        right_b = b[new_end:]
        left_a = a[:old_start]
        left_b = b[:new_start]
        pieces = []
        if left_a or left_b:
            pieces.append(("pair", (left_a, left_b)))
        if snake_length:
            pieces.append(("count", (snake_length, DiffOp.keep)))
        if right_a or right_b:
            pieces.append(("pair", (right_a, right_b)))
        stack.extend(reversed(pieces))
    return result


def _append_simple_replacement(
    result: list[DiffOp],
    old: Sequence[_T],
    new: Sequence[_T],
) -> None:
    result.extend([DiffOp.delete] * len(old))
    result.extend([DiffOp.insert] * len(new))


def _common_prefix(old: Sequence[_T], new: Sequence[_T]) -> int:
    limit = min(len(old), len(new))
    index = 0
    while index < limit and old[index] == new[index]:
        index += 1
    return index


def _common_suffix(
    old: Sequence[_T],
    new: Sequence[_T],
    prefix: int,
) -> int:
    limit = min(len(old), len(new)) - prefix
    index = 0
    while (
        index < limit and old[len(old) - 1 - index] == new[len(new) - 1 - index]
    ):
        index += 1
    return index


def _middle_snake(
    old: Sequence[_T],
    new: Sequence[_T],
) -> IntQuad:
    """查找中间双向路径相交的蛇, 返回正向坐标 ``(x0,y0,x1,y1)``."""
    n = len(old)
    m = len(new)
    delta = n - m
    is_odd = delta % 2 != 0
    max_d = (n + m + 2) // 2
    forward: dict[int, int] = {1: 0}
    reverse: dict[int, int] = {1: 0}
    for d in range(max_d + 1):
        for k in range(-d, d + 1, 2):
            if k == -d or (
                k != d and forward.get(k - 1, -1) < forward.get(k + 1, -1)
            ):
                x = forward.get(k + 1, 0)
            else:
                x = forward.get(k - 1, 0) + 1
            y = x - k
            x0 = x
            y0 = y
            while x < n and y < m and old[x] == new[y]:
                x += 1
                y += 1
            forward[k] = x
            reverse_k = delta - k
            if (
                is_odd
                and -(d - 1) <= reverse_k <= d - 1
                and x + reverse.get(reverse_k, 0) >= n
            ):
                return x0, y0, x, y
        for k in range(-d, d + 1, 2):
            if k == -d or (
                k != d and reverse.get(k - 1, -1) < reverse.get(k + 1, -1)
            ):
                x = reverse.get(k + 1, 0)
            else:
                x = reverse.get(k - 1, 0) + 1
            y = x - k
            x0 = x
            y0 = y
            while x < n and y < m and old[n - 1 - x] == new[m - 1 - y]:
                x += 1
                y += 1
            reverse[k] = x
            forward_k = delta - k
            if (
                not is_odd
                and -d <= forward_k <= d
                and x + forward.get(forward_k, 0) >= n
            ):
                return n - x, m - y, n - x0, m - y0
    return 0, 0, n, m


def _hunk_lines(
    old: bytes,
    new: bytes,
) -> LabeledLines:
    lines: list[NamedBytes] = []
    for op in myers_opcodes(old, new):
        if op.tag is DiffOp.keep:
            lines.append((" ", old[op.old_start : op.old_end]))
        elif op.tag is DiffOp.delete:
            lines.append(("-", old[op.old_start : op.old_end]))
        else:
            lines.append(("+", new[op.new_start : op.new_end]))
    return tuple(lines)
