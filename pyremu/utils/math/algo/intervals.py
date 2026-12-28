"""
区间重叠检测: 按起点排序后以扫描线比较相邻区间.

全量检测的时间复杂度 O(n log n), 空间复杂度 O(n);

指定 focus 时只检查该区间与其余区间,
时间复杂度 O(n), 额外空间 O(1). n 为区间数.
"""

from __future__ import annotations

from collections.abc import Sequence
from itertools import pairwise

from pyremu.basic_types import IntPair


def find_overlap(
    intervals: Sequence[IntPair],
    focus_idx: int | None = None,
) -> IntPair | None:
    """判断一组半开区间 [start, end) 是否存在交集.

    区间按起点升序排列后只需比较相邻区间: 若某两个区间相交, 位于二者之间的
    相邻区间也必然与其中一个相交. 端点相接不算相交.
    指定 focus_idx 时仅检查该索引对应的区间与其余区间.

    Returns:
        存在交集时返回一对相交区间的原始索引, 索引按升序排列; 否则返回 None.
    """
    if focus_idx is not None:
        start, end = intervals[focus_idx]
        for index, (other_start, other_end) in enumerate(intervals):
            if index == focus_idx:
                continue
            if other_start < end and start < other_end:
                first, second = focus_idx, index
                return (first, second) if first < second else (second, first)
        return None
    ordered = sorted(
        ((start, end, index) for index, (start, end) in enumerate(intervals)),
        key=lambda item: (item[0], item[1]),
    )
    for left, right in pairwise(ordered):
        if right[0] < left[1] and left[0] < right[1]:
            first, second = left[2], right[2]
            return (first, second) if first < second else (second, first)
    return None
