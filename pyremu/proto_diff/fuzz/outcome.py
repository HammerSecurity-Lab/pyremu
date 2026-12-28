# SPDX-LICENSE-IDENTIFIER: MIT
"""帧解析结果的到达程度分析.

变异后的报文可能被协议首部解析直接拒绝, 也可能完整解析到传输层; 策略按
解析状态与已解析字段数量判断一次变异是否进入深层路径.
"""

from __future__ import annotations

from dataclasses import dataclass

from pyremu.basic_types import StrValues

_EARLY_REJECT_STATUSES = frozenset(("truncated", "unknown", "unsupported"))
_EXCLUDED_FIELD_KEYS = frozenset(
    ("status", "length", "payload_b64", "integrity_errors")
)


@dataclass(frozen=True, slots=True)
class ParseOutcome:
    """一次帧解析的状态、已解析字段数量与完整性错误."""

    status: str
    field_count: int
    integrity_errors: StrValues = ()

    @property
    def is_early_reject(self) -> bool:
        """报文是否在进入深层解析之前被截断或拒绝."""
        return self.status in _EARLY_REJECT_STATUSES


def parse_outcome(meta: dict | None) -> ParseOutcome | None:
    """从解析元数据提取状态、已解析字段数量与完整性错误."""
    if not isinstance(meta, dict):
        return None
    status = meta.get("status")
    if not isinstance(status, str):
        status = "unknown"
    raw_errors = meta.get("integrity_errors")
    errors = (
        tuple(str(item) for item in raw_errors)
        if isinstance(raw_errors, (list, tuple))
        else ()
    )
    return ParseOutcome(status, _count_fields(meta), errors)


def _count_fields(value: dict) -> int:
    total = 0
    for key, item in value.items():
        if key in _EXCLUDED_FIELD_KEYS:
            continue
        if isinstance(item, dict):
            total += _count_fields(item)
        elif isinstance(item, list):
            total += len(item)
        else:
            total += 1
    return total


__all__ = ["ParseOutcome", "parse_outcome"]
