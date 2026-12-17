"""按字节偏移重组分片."""

from __future__ import annotations

from collections.abc import Sequence


class FragmentReassembler:
    """按字节偏移重组分片, 支持乱序、重复与重叠策略."""

    def __init__(
        self,
        max_size: int | None = None,
        overlap: str = "reject",
    ) -> None:
        if overlap not in ("reject", "ignore", "overwrite"):
            raise ValueError(f"未知重叠策略: {overlap}")
        self._max_size = max_size
        self._overlap = overlap
        self._segments: list[tuple[int, bytes]] = []

    @property
    def segments(self) -> tuple[tuple[int, bytes], ...]:
        return tuple(self._segments)

    def add(self, offset: int, data: bytes) -> bool:
        """加入一段数据; 返回是否实际写入新的字节."""
        if offset < 0:
            raise ValueError("偏移不能为负")
        if not data:
            return False
        end = offset + len(data)
        if self._max_size is not None and end > self._max_size:
            raise ValueError("分片超出最大长度")
        self._check_conflicts(offset, data)
        if self._overlap == "overwrite":
            pieces = [(offset, data)]
            self._segments = _remove_interval_from_segments(
                self._segments, offset, end
            )
            self._segments.extend(pieces)
            self._segments.sort(key=lambda item: item[0])
            return True
        pieces = _uncovered_slices(
            self._segments,
            offset,
            end,
            data,
        )
        if not pieces:
            return False
        self._segments.extend(pieces)
        self._segments.sort(key=lambda item: item[0])
        return True

    def _check_conflicts(self, offset: int, data: bytes) -> None:
        if self._overlap == "overwrite":
            return
        end = offset + len(data)
        for start, existing in self._segments:
            stop = start + len(existing)
            lo = max(offset, start)
            hi = min(end, stop)
            if lo >= hi:
                continue
            if (
                existing[lo - start : hi - start]
                != data[lo - offset : hi - offset]
            ):
                if self._overlap == "reject":
                    raise ValueError(f"重叠片段内容不一致: 偏移 {lo}")

    def assemble(self, total_length: int | None = None) -> bytes | None:
        """覆盖从 0 开始且完整时返回重组结果, 否则返回 None."""
        if not self._segments or self._segments[0][0] != 0:
            return None
        cursor = 0
        parts: list[bytes] = []
        for start, data in self._segments:
            if start != cursor:
                return None
            parts.append(data)
            cursor += len(data)
        if total_length is not None and cursor != total_length:
            return None
        return b"".join(parts)

    def assemble_available(self) -> bytes:
        """按偏移顺序拼接已收到的全部字节, 不要求连续."""
        return b"".join(data for _start, data in self._segments)

    def assemble_prefix(self) -> tuple[bytes, int]:
        """返回从 0 开始连续可用的字节与下一偏移."""
        parts: list[bytes] = []
        cursor = 0
        for start, data in self._segments:
            if start > cursor:
                break
            piece = data[cursor - start :] if start < cursor else data
            if not piece:
                continue
            parts.append(piece)
            cursor += len(piece)
        return b"".join(parts), cursor

    def missing_ranges(self, total_length: int) -> list[tuple[int, int]]:
        """给出 [0,total_length) 中尚未覆盖的区间."""
        missing: list[tuple[int, int]] = []
        cursor = 0
        for start, data in self._segments:
            stop = start + len(data)
            if start > cursor:
                missing.append((cursor, min(start, total_length)))
            cursor = max(cursor, stop)
            if cursor >= total_length:
                break
        if cursor < total_length:
            missing.append((cursor, total_length))
        return [(start, stop) for start, stop in missing if start < stop]


def _remove_interval_from_segments(
    segments: Sequence[tuple[int, bytes]],
    cut_start: int,
    cut_end: int,
) -> list[tuple[int, bytes]]:
    """返回扣除 [cut_start, cut_end) 区间后的已有分段列表."""
    result: list[tuple[int, bytes]] = []
    for start, data in segments:
        end = start + len(data)
        if end <= cut_start or start >= cut_end:
            result.append((start, data))
            continue
        if start < cut_start:
            result.append((start, data[: cut_start - start]))
        if end > cut_end:
            result.append((cut_end, data[cut_end - start :]))
    return result


def _uncovered_slices(
    segments: Sequence[tuple[int, bytes]],
    offset: int,
    end: int,
    data: bytes,
) -> list[tuple[int, bytes]]:
    """返回新数据中未被已有分段覆盖的切片列表."""
    pieces: list[tuple[int, bytes]] = []
    cursor = offset
    for start, existing in segments:
        stop = start + len(existing)
        if stop <= cursor or start >= end:
            continue
        if start > cursor:
            pieces.append((cursor, data[cursor - offset : start - offset]))
        cursor = max(cursor, stop)
        if cursor >= end:
            break
    if cursor < end:
        pieces.append((cursor, data[cursor - offset : end - offset]))
    return [item for item in pieces if item[1]]
